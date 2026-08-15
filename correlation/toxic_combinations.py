"""
This is the differentiating piece of RiskWeave.

Point-in-time scanners (Trivy, Grype, kube-bench) each tell you a fact in
isolation: "this package has a critical CVE" or "this pod runs as root."
Neither fact alone is usually urgent. The combination is what attackers
actually exploit -- a vulnerable dependency inside a workload that's also
internet-facing, privileged, or bound to an over-permissive role.

This module runs the correlation query, scores each finding, and writes
results to toxic_combinations for the AI layer and dashboard to consume.

Usage:
    python toxic_combinations.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection

# Scoring philosophy: CVE severity sets a LOW FLOOR; reachability context
# is what earns a high score. This is the whole point of the tool -- a
# critical CVE in a sealed, hardened workload is not an emergency, while
# the same CVE in an exposed + privileged + over-permissioned workload is.
#
# So severity contributes only a few points. Exposure, privilege, and RBAC
# are the dominant terms. A hardened workload with critical CVEs lands
# around 4-5 ("patch soon, not on fire"); a workload that's genuinely
# reachable and dangerous climbs toward 10.
#
# Weights are transparent and meant to be argued with -- tune against your
# own environment or real incident data.
SEVERITY_BASE = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "unknown": 1.5}

CORRELATION_QUERY = """
SELECT
    w.id            AS workload_id,
    w.namespace,
    w.workload_name,
    w.is_privileged,
    w.runs_as_root,
    w.host_network,
    w.publicly_exposed,
    v.id            AS vulnerability_id,
    v.cve_id,
    v.severity,
    v.cvss_score,
    d.package_name,
    d.version,
    rb.rbac_binding_id,
    rb.grants_wildcard,
    rb.grants_secrets_access,
    rb.grants_cluster_admin
FROM workloads w
JOIN images img          ON w.image_id = img.id
JOIN dependencies d       ON d.image_id = img.id
JOIN vulnerabilities v    ON v.dependency_id = d.id
-- Pre-aggregate RBAC to ONE row per service account. A service account can
-- have many bindings; joining them raw multiplies every vulnerability by the
-- binding count (this was the source of duplicate findings). Collapsing with
-- bool_or gives the effective permissions in a single row, so one workload +
-- one CVE = exactly one finding.
LEFT JOIN (
    SELECT
        namespace,
        service_account_name,
        MIN(id)                      AS rbac_binding_id,
        bool_or(grants_wildcard)      AS grants_wildcard,
        bool_or(grants_secrets_access) AS grants_secrets_access,
        bool_or(grants_cluster_admin)  AS grants_cluster_admin
    FROM rbac_bindings
    GROUP BY namespace, service_account_name
) rb ON rb.namespace = w.namespace AND rb.service_account_name = w.service_account_name
WHERE v.severity IN ('critical', 'high')
"""


def score_row(row) -> tuple[float, str, str]:
    """Return (score, reasoning, mitre_technique) for a correlation row."""
    score = SEVERITY_BASE.get(row["severity"], 3.0)
    reasons = [f"{row['cve_id']} ({row['severity']}) in {row['package_name']}=={row['version']}"]
    technique = "T1610 (Deploy Container)"  # default, refined below

    if row["publicly_exposed"]:
        score += 3.0
        reasons.append("workload is publicly exposed (LoadBalancer/NodePort)")
        technique = "T1190 (Exploit Public-Facing Application)"

    if row["is_privileged"]:
        score += 2.5
        reasons.append("container runs privileged")
        technique = "T1611 (Escape to Host)"

    if row["runs_as_root"]:
        score += 1.0
        reasons.append("container runs as root")

    if row["host_network"]:
        score += 1.0
        reasons.append("host network access enabled")

    if row.get("grants_cluster_admin"):
        score += 3.5
        reasons.append("service account bound to cluster-admin")
        technique = "T1078.004 (Valid Accounts: Cloud Accounts) -> cluster-wide impact"
    elif row.get("grants_wildcard"):
        score += 2.0
        reasons.append("service account has wildcard (*) RBAC permissions")
    elif row.get("grants_secrets_access"):
        score += 1.5
        reasons.append("service account can read secrets")

    score = min(score, 10.0)  # cap for readability, this is a priority signal not a real CVSS
    reasoning = "; ".join(reasons)
    return score, reasoning, technique


def run_correlation(conn):
    with conn.cursor() as cur:
        # Idempotent: correlation is a full recompute from current scan data,
        # so clear prior output first. Otherwise re-running appends a fresh
        # copy of every finding on top of the old ones (this is why the counts
        # kept doubling). Resolved flags are triage state tied to a given scan;
        # a re-scan legitimately starts that state fresh.
        cur.execute("TRUNCATE toxic_combinations RESTART IDENTITY")

        cur.execute(CORRELATION_QUERY)
        rows = cur.fetchall()

        written = 0
        for row in rows:
            score, reasoning, technique = score_row(row)
            cur.execute(
                """
                INSERT INTO toxic_combinations
                    (workload_id, vulnerability_id, rbac_binding_id, risk_score, reasoning, mitre_technique)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (row["workload_id"], row["vulnerability_id"], row["rbac_binding_id"],
                 score, reasoning, technique),
            )
            written += 1
    conn.commit()
    return written


def top_findings(conn, limit: int = 10):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT tc.risk_score, tc.reasoning, tc.mitre_technique,
                   w.namespace, w.workload_name
            FROM toxic_combinations tc
            JOIN workloads w ON w.id = tc.workload_id
            WHERE tc.resolved = FALSE
            ORDER BY tc.risk_score DESC
            LIMIT %s
            """,
            (limit,),
        )
        return cur.fetchall()


def main():
    conn = get_connection()
    try:
        n = run_correlation(conn)
        print(f"Wrote {n} correlated findings.\n")
        print("Top risks:")
        for row in top_findings(conn):
            print(f"  [{row['risk_score']:.1f}] {row['namespace']}/{row['workload_name']} "
                  f"-> {row['mitre_technique']}\n      {row['reasoning']}")
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
