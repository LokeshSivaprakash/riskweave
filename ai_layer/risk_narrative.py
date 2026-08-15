"""
Turns a toxic_combinations row into a plain-English narrative + remediation
plan a human can act on without knowing what CVSS or RBAC means. This is
what closes the gap between "we have 400 findings" and "here's what to
fix Monday morning and why."

Requires OPENAI_API_KEY in the environment (see .env.example).

Usage:
    python risk_narrative.py --limit 5
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openai import OpenAI
from ingestion.db import get_connection

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))

SYSTEM_PROMPT = """You are a security analyst assistant. You are given a single \
correlated finding from a Kubernetes + dependency risk graph. Write:
1. A one-paragraph plain-English explanation of why this specific combination \
   is dangerous (not just "this is a high CVE" -- explain the attack path).
2. A ranked, concrete remediation plan (2-4 steps), most impactful first.
3. The single most relevant MITRE ATT&CK for Containers technique, if not already given.

Be direct and specific. No generic security advice ("keep software updated"). \
Reference the actual package, workload, and permissions given to you."""


def fetch_unresolved(conn, limit: int):
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT tc.id, tc.risk_score, tc.reasoning, tc.mitre_technique,
                   w.namespace, w.workload_name, w.service_account_name
            FROM toxic_combinations tc
            JOIN workloads w ON w.id = tc.workload_id
            WHERE tc.resolved = FALSE AND tc.risk_score >= 7.0
            ORDER BY tc.risk_score DESC
            LIMIT %s
            """,
            (limit,),
        )
        return cur.fetchall()


def generate_narrative(finding: dict) -> str:
    user_prompt = (
        f"Workload: {finding['namespace']}/{finding['workload_name']}\n"
        f"Service account: {finding['service_account_name']}\n"
        f"Risk score: {finding['risk_score']}\n"
        f"Correlated facts: {finding['reasoning']}\n"
        f"Preliminary MITRE mapping: {finding['mitre_technique']}\n"
    )
    response = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        max_tokens=500,
    )
    return response.choices[0].message.content


def save_narrative(conn, finding_id: int, narrative: str):
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE toxic_combinations SET reasoning = %s WHERE id = %s",
            (narrative, finding_id),
        )
    conn.commit()


def main():
    parser = argparse.ArgumentParser(description="Generate AI narratives for top unresolved findings")
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--dry-run", action="store_true", help="Print narratives without saving")
    args = parser.parse_args()

    if not os.environ.get("OPENAI_API_KEY"):
        print("OPENAI_API_KEY not set. Add it to your .env file.", file=sys.stderr)
        sys.exit(1)

    conn = get_connection()
    try:
        findings = fetch_unresolved(conn, args.limit)
        if not findings:
            print("No unresolved high-risk findings above threshold 7.0.")
            return

        for f in findings:
            print(f"\n=== {f['namespace']}/{f['workload_name']} (score {f['risk_score']:.1f}) ===")
            narrative = generate_narrative(f)
            print(narrative)
            if not args.dry_run:
                save_narrative(conn, f["id"], narrative)
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
