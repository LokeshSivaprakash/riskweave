"""
Seed the canonical demo scenario directly into the database, WITHOUT needing
a Kubernetes cluster or image scans. This exists so someone evaluating
RiskWeave can see the correlation engine and dashboard working in under a
minute, before investing time in wiring up their own cluster.

The scenario is two contrasted workloads:
  - checkout-service : exposed + privileged + cluster-admin  (a real attack path)
  - internal-worker  : hardened, scoped RBAC, not exposed     (scary CVEs, but safe)

Both carry equally-severe CVEs on purpose, so the score gap comes purely from
context -- which is the whole point of the tool.

Usage:
    python demo/seed_demo_data.py
    python cli.py correlate
    python cli.py dashboard
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection


SEED_SQL = """
INSERT INTO images (image_ref) VALUES
    ('demo/checkout-service:1.0'), ('demo/internal-worker:1.0');

INSERT INTO dependencies (image_id, package_name, version, ecosystem) VALUES
    ((SELECT id FROM images WHERE image_ref='demo/checkout-service:1.0'), 'marsdb', '0.6.11', 'npm'),
    ((SELECT id FROM images WHERE image_ref='demo/checkout-service:1.0'), 'jsonwebtoken', '0.4.0', 'npm'),
    ((SELECT id FROM images WHERE image_ref='demo/internal-worker:1.0'), 'openssl', '1.1.1w', 'apk'),
    ((SELECT id FROM images WHERE image_ref='demo/internal-worker:1.0'), 'libc6', '2.31', 'deb');

INSERT INTO vulnerabilities (dependency_id, cve_id, severity, cvss_score, fixed_version) VALUES
    ((SELECT id FROM dependencies WHERE package_name='marsdb'), 'CVE-2023-46233', 'critical', 9.8, '1.0.0'),
    ((SELECT id FROM dependencies WHERE package_name='jsonwebtoken'), 'CVE-2022-23529', 'high', 7.6, '9.0.0'),
    ((SELECT id FROM dependencies WHERE package_name='openssl'), 'CVE-2024-6119', 'critical', 9.1, '1.1.1x'),
    ((SELECT id FROM dependencies WHERE package_name='libc6'), 'CVE-2023-4911', 'high', 7.8, '2.31-13+deb11u6');

INSERT INTO workloads
    (namespace, workload_name, workload_kind, image_id, service_account_name,
     is_privileged, runs_as_root, host_network, publicly_exposed) VALUES
    ('default', 'checkout-service', 'Deployment',
     (SELECT id FROM images WHERE image_ref='demo/checkout-service:1.0'),
     'checkout-service-sa', TRUE, TRUE, FALSE, TRUE),
    ('default', 'internal-worker', 'Deployment',
     (SELECT id FROM images WHERE image_ref='demo/internal-worker:1.0'),
     'internal-worker-sa', FALSE, FALSE, FALSE, FALSE);

INSERT INTO rbac_bindings
    (namespace, service_account_name, role_name, is_cluster_role,
     grants_wildcard, grants_secrets_access, grants_cluster_admin) VALUES
    ('default', 'checkout-service-sa', 'cluster-admin', TRUE, TRUE, TRUE, TRUE),
    ('default', 'internal-worker-sa', 'internal-worker-role', FALSE, FALSE, FALSE, FALSE);
"""


def main():
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            # Wipe any prior data so the demo is deterministic and repeatable.
            cur.execute("""
                TRUNCATE toxic_combinations, vulnerabilities, dependencies,
                         rbac_bindings, workloads, images, config_findings, scans
                RESTART IDENTITY CASCADE
            """)
            cur.execute(SEED_SQL)
        conn.commit()
        print("Seeded demo scenario: checkout-service (exposed+privileged+cluster-admin) "
              "and internal-worker (hardened).")
        print("Next:  python cli.py correlate   then   python cli.py dashboard")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
