"""
RiskWeave web dashboard. A thin Flask app -- no build step, no JS framework,
because the point of this project is the correlation logic, not the
frontend. It queries Postgres directly and renders server-side.

The main view is WORKLOAD-CENTRIC: one row per workload, ranked by risk,
because the unit a human actually triages is the workload ("this whole
thing is a catastrophe"), not each of its 400 individual CVEs. The
per-CVE breakdown lives on a dedicated detail page per workload.

Run with: python cli.py dashboard
Or directly: python dashboard/app.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, render_template, request, jsonify, abort
from ingestion.db import get_connection

app = Flask(__name__)


def fetch_summary_stats(conn):
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM workloads")
        n_workloads = cur.fetchone()["n"]

        cur.execute("SELECT COUNT(*) AS n FROM vulnerabilities WHERE severity IN ('critical','high')")
        n_vulns = cur.fetchone()["n"]

        # count DISTINCT workloads with unresolved findings, not raw rows --
        # otherwise this number is dominated by CVE volume, which is the
        # exact noise problem this view exists to solve.
        cur.execute("""
            SELECT COUNT(DISTINCT workload_id) AS n
            FROM toxic_combinations WHERE resolved = FALSE
        """)
        n_toxic = cur.fetchone()["n"]

        cur.execute("""
            SELECT COUNT(DISTINCT workload_id) AS n
            FROM toxic_combinations WHERE resolved = FALSE AND risk_score >= 8
        """)
        n_critical = cur.fetchone()["n"]

    return {
        "workloads": n_workloads,
        "high_severity_vulns": n_vulns,
        "at_risk_workloads": n_toxic,
        "critical_workloads": n_critical,
    }


def fetch_workload_rollup(conn, min_score: float = 0, show_resolved: bool = False):
    """
    One row per workload. Score is the workload's WORST single finding
    (context-driven, not inflated by CVE count). CVE volume is reported
    separately as its own signal, per the design decision.
    """
    resolved_clause = "" if show_resolved else "AND tc.resolved = FALSE"
    query = f"""
        SELECT
            w.id                          AS workload_id,
            w.namespace,
            w.workload_name,
            w.is_privileged,
            w.publicly_exposed,
            w.runs_as_root,
            MAX(tc.risk_score)            AS top_score,
            COUNT(*)                      AS finding_count,
            COUNT(*) FILTER (WHERE v.severity = 'critical') AS critical_count,
            COUNT(*) FILTER (WHERE v.severity = 'high')     AS high_count,
            -- grab the reasoning + technique from the single worst finding
            (ARRAY_AGG(tc.mitre_technique ORDER BY tc.risk_score DESC))[1] AS top_technique,
            (ARRAY_AGG(v.cve_id ORDER BY tc.risk_score DESC))[1]           AS top_cve
        FROM toxic_combinations tc
        JOIN workloads w ON w.id = tc.workload_id
        LEFT JOIN vulnerabilities v ON v.id = tc.vulnerability_id
        WHERE TRUE {resolved_clause}
        GROUP BY w.id, w.namespace, w.workload_name, w.is_privileged,
                 w.publicly_exposed, w.runs_as_root
        HAVING MAX(tc.risk_score) >= %s
        ORDER BY top_score DESC, finding_count DESC
    """
    with conn.cursor() as cur:
        cur.execute(query, [min_score])
        return cur.fetchall()


def fetch_workload_detail(conn, workload_id: int):
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM workloads WHERE id = %s", (workload_id,))
        workload = cur.fetchone()
        if workload is None:
            return None, []

        cur.execute("""
            SELECT tc.id, tc.risk_score, tc.reasoning, tc.mitre_technique, tc.resolved,
                   v.cve_id, v.severity, v.cvss_score, v.fixed_version,
                   d.package_name, d.version AS package_version
            FROM toxic_combinations tc
            LEFT JOIN vulnerabilities v ON v.id = tc.vulnerability_id
            LEFT JOIN dependencies d ON d.id = v.dependency_id
            WHERE tc.workload_id = %s
            ORDER BY tc.risk_score DESC, v.severity DESC
        """, (workload_id,))
        findings = cur.fetchall()
    return workload, findings


@app.route("/")
def index():
    conn = get_connection()
    try:
        min_score = float(request.args.get("min_score", 0))
        show_resolved = request.args.get("show_resolved") == "1"

        stats = fetch_summary_stats(conn)
        workloads = fetch_workload_rollup(conn, min_score, show_resolved)
    finally:
        conn.close()

    return render_template(
        "index.html", stats=stats, workloads=workloads,
        min_score=min_score, show_resolved=show_resolved
    )


@app.route("/workload/<int:workload_id>")
def workload_detail(workload_id):
    conn = get_connection()
    try:
        workload, findings = fetch_workload_detail(conn, workload_id)
    finally:
        conn.close()

    if workload is None:
        abort(404)

    return render_template("workload.html", workload=workload, findings=findings)


@app.route("/api/workloads/<int:workload_id>/resolve", methods=["POST"])
def resolve_workload(workload_id):
    """Resolve ALL findings for a workload at once -- the triage unit is the
    workload, so resolving one CVE at a time would be busywork."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE toxic_combinations SET resolved = TRUE WHERE workload_id = %s",
                (workload_id,),
            )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/findings/<int:finding_id>/resolve", methods=["POST"])
def resolve_finding(finding_id):
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE toxic_combinations SET resolved = TRUE WHERE id = %s",
                (finding_id,),
            )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"status": "ok"})


@app.route("/api/workloads")
def api_workloads():
    """JSON rollup endpoint, one entry per workload."""
    conn = get_connection()
    try:
        min_score = float(request.args.get("min_score", 0))
        workloads = fetch_workload_rollup(conn, min_score)
    finally:
        conn.close()
    return jsonify([dict(w) for w in workloads])


if __name__ == "__main__":
    port = int(os.environ.get("FLASK_RUN_PORT", 5050))
    app.run(host="127.0.0.1", port=port, debug=True)
