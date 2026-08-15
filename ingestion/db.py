"""Shared Postgres connection helper for all ingestion modules."""
import os
import psycopg2
from psycopg2.extras import RealDictCursor
from dotenv import load_dotenv

load_dotenv()

DB_DSN = os.environ.get(
    "RISKWEAVE_DB_DSN",
    "dbname=riskweave user=riskweave password=riskweave host=localhost port=5432",
)


def get_connection():
    """Return a new psycopg2 connection. Caller is responsible for closing it."""
    return psycopg2.connect(DB_DSN, cursor_factory=RealDictCursor)


def record_scan(conn, scan_type: str, source_tool: str, target: str, raw_output_path: str = None) -> int:
    """Log a scan event and return its id, for audit trail purposes."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO scans (scan_type, source_tool, target, raw_output_path)
            VALUES (%s, %s, %s, %s)
            RETURNING id
            """,
            (scan_type, source_tool, target, raw_output_path),
        )
        scan_id = cur.fetchone()["id"]
    conn.commit()
    return scan_id
