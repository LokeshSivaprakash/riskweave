"""
Parse a Syft SBOM (JSON output) and load images + dependencies into RiskWeave's DB.

Generate the input with:
    syft <image_ref> -o syft-json > sbom.json

Usage:
    python parse_sbom.py --image <image_ref> --sbom-file sbom.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection, record_scan


def upsert_image(conn, image_ref: str) -> int:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO images (image_ref, last_scanned)
            VALUES (%s, now())
            ON CONFLICT (image_ref)
            DO UPDATE SET last_scanned = now()
            RETURNING id
            """,
            (image_ref,),
        )
        image_id = cur.fetchone()["id"]
    conn.commit()
    return image_id


def load_sbom(conn, image_id: int, sbom_path: str) -> int:
    with open(sbom_path, "r", encoding="utf-8") as f:
        sbom = json.load(f)

    artifacts = sbom.get("artifacts", [])
    count = 0
    with conn.cursor() as cur:
        for artifact in artifacts:
            name = artifact.get("name")
            version = artifact.get("version")
            ecosystem = artifact.get("type")  # syft calls this "type": npm, python, go-module, etc.
            if not name or not version:
                continue
            cur.execute(
                """
                INSERT INTO dependencies (image_id, package_name, version, ecosystem)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (image_id, package_name, version) DO NOTHING
                """,
                (image_id, name, version, ecosystem),
            )
            count += 1
    conn.commit()
    return count


def main():
    parser = argparse.ArgumentParser(description="Load a Syft SBOM into RiskWeave")
    parser.add_argument("--image", required=True, help="Image reference, e.g. myapp:1.2.3")
    parser.add_argument("--sbom-file", required=True, help="Path to syft-json output")
    args = parser.parse_args()

    conn = get_connection()
    try:
        image_id = upsert_image(conn, args.image)
        record_scan(conn, scan_type="sbom", source_tool="syft", target=args.image, raw_output_path=args.sbom_file)
        n = load_sbom(conn, image_id, args.sbom_file)
        print(f"Loaded {n} dependencies for image '{args.image}' (image_id={image_id})")
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
