"""
Parse kube-bench JSON output (CIS Kubernetes Benchmark results) into
the config_findings table. These are cluster-wide/control-plane level
findings (e.g. "API server --anonymous-auth is not set to false").

Generate the input with:
    kube-bench run --json > kube-bench.json

Usage:
    python parse_k8s_config.py --cluster <cluster_name> --report-file kube-bench.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection, record_scan


def load_findings(conn, cluster_name: str, report_path: str):
    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    controls = report.get("Controls", [])
    loaded = 0

    with conn.cursor() as cur:
        for control in controls:
            for test in control.get("tests", []):
                for result in test.get("results", []):
                    status = result.get("status")
                    if status not in ("FAIL", "WARN"):
                        continue  # only load actionable findings, not every PASS
                    cur.execute(
                        """
                        INSERT INTO config_findings
                            (namespace, workload_name, check_id, description, severity, remediation)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            cluster_name,        # cluster-level findings, stored in namespace col for now
                            None,
                            result.get("test_number", "unknown"),
                            result.get("test_desc"),
                            "high" if status == "FAIL" else "medium",
                            result.get("remediation"),
                        ),
                    )
                    loaded += 1
    conn.commit()
    return loaded


def main():
    parser = argparse.ArgumentParser(description="Load kube-bench results into RiskWeave")
    parser.add_argument("--cluster", required=True, help="Cluster name/label for this scan")
    parser.add_argument("--report-file", required=True, help="Path to kube-bench json output")
    args = parser.parse_args()

    conn = get_connection()
    try:
        record_scan(conn, scan_type="k8s_config", source_tool="kube-bench", target=args.cluster,
                    raw_output_path=args.report_file)
        n = load_findings(conn, args.cluster, args.report_file)
        print(f"Loaded {n} CIS benchmark findings for cluster '{args.cluster}'")
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
