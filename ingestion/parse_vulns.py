"""
Parse a Grype vulnerability scan (JSON output) and load CVEs against
already-ingested dependencies. Run parse_sbom.py first so the
dependency rows this joins against actually exist.

Generate the input with:
    grype <image_ref> -o json > vulns.json

Usage:
    python parse_vulns.py --image <image_ref> --vuln-file vulns.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection, record_scan


def get_image_id(conn, image_ref: str):
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM images WHERE image_ref = %s", (image_ref,))
        row = cur.fetchone()
        return row["id"] if row else None


def get_dependency_id(conn, image_id: int, package_name: str, version: str):
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM dependencies WHERE image_id = %s AND package_name = %s AND version = %s",
            (image_id, package_name, version),
        )
        row = cur.fetchone()
        return row["id"] if row else None


def load_vulns(conn, image_id: int, vuln_path: str):
    with open(vuln_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    matches = report.get("matches", [])
    loaded, skipped = 0, 0

    with conn.cursor() as cur:
        for match in matches:
            vuln = match.get("vulnerability", {})
            artifact = match.get("artifact", {})

            package_name = artifact.get("name")
            version = artifact.get("version")
            cve_id = vuln.get("id")
            severity = (vuln.get("severity") or "unknown").lower()
            cvss_list = vuln.get("cvss", [])
            cvss_score = cvss_list[0].get("metrics", {}).get("baseScore") if cvss_list else None
            fixed_versions = vuln.get("fix", {}).get("versions", [])
            fixed_version = fixed_versions[0] if fixed_versions else None

            dependency_id = get_dependency_id(conn, image_id, package_name, version)
            if dependency_id is None:
                # Dependency wasn't in the SBOM we loaded -- likely an OS package
                # Grype found via base image scanning. Skip rather than guess.
                skipped += 1
                continue

            cur.execute(
                """
                INSERT INTO vulnerabilities (dependency_id, cve_id, severity, cvss_score, fixed_version)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (dependency_id, cve_id) DO UPDATE
                SET severity = EXCLUDED.severity, cvss_score = EXCLUDED.cvss_score
                """,
                (dependency_id, cve_id, severity, cvss_score, fixed_version),
            )
            loaded += 1

    conn.commit()
    return loaded, skipped


def main():
    parser = argparse.ArgumentParser(description="Load a Grype vuln scan into RiskWeave")
    parser.add_argument("--image", required=True, help="Image reference, must match parse_sbom.py's --image")
    parser.add_argument("--vuln-file", required=True, help="Path to grype json output")
    args = parser.parse_args()

    conn = get_connection()
    try:
        image_id = get_image_id(conn, args.image)
        if image_id is None:
            print(f"Image '{args.image}' not found. Run parse_sbom.py for it first.", file=sys.stderr)
            sys.exit(1)

        record_scan(conn, scan_type="vuln", source_tool="grype", target=args.image, raw_output_path=args.vuln_file)
        loaded, skipped = load_vulns(conn, image_id, args.vuln_file)
        print(f"Loaded {loaded} vulnerabilities ({skipped} skipped, no matching dependency row)")
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
