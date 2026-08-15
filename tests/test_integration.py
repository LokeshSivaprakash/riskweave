"""
Integration tests: parsers + correlation query + dedup/idempotency, against
a REAL Postgres database. These are the tests that prove the whole pipeline
works end to end, not just the scoring math in isolation.

They are SKIPPED automatically if no database is reachable, so `pytest` still
runs cleanly for someone who only wants the fast unit tests. To run them:

    # start a throwaway postgres (or use your dev one)
    docker run --rm -d -p 5432:5432 -e POSTGRES_DB=riskweave_test \
        -e POSTGRES_USER=riskweave -e POSTGRES_PASSWORD=riskweave \
        --name rw_test_db postgres:16
    export RISKWEAVE_TEST_DSN="dbname=riskweave_test user=riskweave password=riskweave host=localhost port=5432"
    pytest tests/test_integration.py -v

The suite creates the schema fresh, loads fixture scanner output, runs the
correlation engine, and asserts on the results -- including the two bugs we
fixed (RBAC-join duplication and re-run idempotency), so they can never
silently come back.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "..", "schema.sql")

# Use a dedicated TEST dsn so we never touch a real riskweave database.
TEST_DSN = os.environ.get("RISKWEAVE_TEST_DSN")

# Skip the whole module cleanly if there's no test database configured/reachable.
pytestmark = pytest.mark.skipif(
    not TEST_DSN, reason="RISKWEAVE_TEST_DSN not set; skipping DB integration tests"
)


@pytest.fixture
def conn():
    """A fresh, schema-loaded database connection for each test."""
    import psycopg2
    from psycopg2.extras import RealDictCursor

    # Point the app's db helper at the test database for this process.
    os.environ["RISKWEAVE_DB_DSN"] = TEST_DSN

    connection = psycopg2.connect(TEST_DSN, cursor_factory=RealDictCursor)
    with open(SCHEMA_PATH) as f:
        schema = f.read()
    with connection.cursor() as cur:
        # Clean slate every test.
        cur.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        cur.execute(schema)
    connection.commit()
    yield connection
    connection.close()


def _seed_scenario(connection):
    """Seed the canonical two-workload scenario: one exposed+privileged+
    cluster-admin (checkout-service) and one hardened (internal-worker),
    plus DELIBERATELY duplicated RBAC bindings to exercise the dedup fix."""
    with connection.cursor() as cur:
        cur.execute("INSERT INTO images (image_ref) VALUES ('juice:test'),('nginx:test')")
        cur.execute("""
            INSERT INTO dependencies (image_id, package_name, version, ecosystem) VALUES
            (1,'marsdb','0.6.11','npm'),(2,'openssl','3.0.2','apk')
        """)
        cur.execute("""
            INSERT INTO vulnerabilities (dependency_id, cve_id, severity, cvss_score) VALUES
            (1,'CVE-CRIT','critical',9.5),(2,'CVE-CRIT2','critical',9.5)
        """)
        cur.execute("""
            INSERT INTO workloads
                (namespace, workload_name, image_id, service_account_name,
                 is_privileged, runs_as_root, publicly_exposed) VALUES
            ('default','checkout-service',1,'checkout-sa',TRUE,TRUE,TRUE),
            ('default','internal-worker',2,'worker-sa',FALSE,FALSE,FALSE)
        """)
        # 3 identical cluster-admin bindings for checkout-sa -> must NOT multiply findings
        cur.execute("""
            INSERT INTO rbac_bindings
                (namespace, service_account_name, role_name, is_cluster_role, grants_cluster_admin) VALUES
            ('default','checkout-sa','cluster-admin',TRUE,TRUE),
            ('default','checkout-sa','cluster-admin',TRUE,TRUE),
            ('default','checkout-sa','cluster-admin',TRUE,TRUE)
        """)
    connection.commit()


def test_sbom_parser_loads_dependencies(conn):
    from ingestion import parse_sbom
    image_id = parse_sbom.upsert_image(conn, "testimage:1.0")
    n = parse_sbom.load_sbom(conn, image_id, os.path.join(FIXTURES, "sample_sbom.json"))
    assert n == 3
    with conn.cursor() as cur:
        cur.execute("SELECT package_name FROM dependencies ORDER BY package_name")
        names = [r["package_name"] for r in cur.fetchall()]
    assert names == ["express", "lodash", "openssl"]


def test_vuln_parser_matches_and_skips_orphans(conn):
    from ingestion import parse_sbom, parse_vulns
    image_id = parse_sbom.upsert_image(conn, "testimage:1.0")
    parse_sbom.load_sbom(conn, image_id, os.path.join(FIXTURES, "sample_sbom.json"))
    loaded, skipped = parse_vulns.load_vulns(conn, image_id, os.path.join(FIXTURES, "sample_vulns.json"))
    # lodash + openssl match loaded deps; orphan-package has no dependency row -> skipped
    assert loaded == 2
    assert skipped == 1
    with conn.cursor() as cur:
        cur.execute("SELECT severity FROM vulnerabilities WHERE cve_id = 'CVE-2024-6119'")
        assert cur.fetchone()["severity"] == "critical"  # normalized to lowercase


def test_correlation_deduplicates_rbac(conn):
    """3 duplicate cluster-admin bindings must NOT triple the findings."""
    from correlation import toxic_combinations
    _seed_scenario(conn)
    toxic_combinations.run_correlation(conn)
    with conn.cursor() as cur:
        cur.execute("""
            SELECT w.workload_name, COUNT(*) AS n
            FROM toxic_combinations tc JOIN workloads w ON w.id = tc.workload_id
            GROUP BY w.workload_name
        """)
        counts = {r["workload_name"]: r["n"] for r in cur.fetchall()}
    # each workload has exactly 1 critical CVE -> exactly 1 finding, despite 3 bindings
    assert counts["checkout-service"] == 1
    assert counts["internal-worker"] == 1


def test_correlation_is_idempotent(conn):
    """Running correlate twice must not double the row count."""
    from correlation import toxic_combinations
    _seed_scenario(conn)
    toxic_combinations.run_correlation(conn)
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM toxic_combinations")
        first = cur.fetchone()["n"]
    toxic_combinations.run_correlation(conn)
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM toxic_combinations")
        second = cur.fetchone()["n"]
    assert first == second


def test_reachable_workload_outscores_hardened(conn):
    """The whole thesis, end to end: the exposed/privileged/cluster-admin
    workload must score higher than the hardened one, even though both carry
    an equally-severe (critical) CVE."""
    from correlation import toxic_combinations
    _seed_scenario(conn)
    toxic_combinations.run_correlation(conn)
    with conn.cursor() as cur:
        cur.execute("""
            SELECT w.workload_name, MAX(tc.risk_score) AS score
            FROM toxic_combinations tc JOIN workloads w ON w.id = tc.workload_id
            GROUP BY w.workload_name
        """)
        scores = {r["workload_name"]: float(r["score"]) for r in cur.fetchall()}
    assert scores["checkout-service"] == 10.0
    assert scores["internal-worker"] < 5.0
    assert scores["checkout-service"] > scores["internal-worker"]
