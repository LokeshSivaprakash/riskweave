#!/usr/bin/env python3
"""
RiskWeave CLI -- one entry point for the whole pipeline.

Examples:
    riskweave init-db
    riskweave scan-image --image myapp:latest
    riskweave load-k8s
    riskweave correlate
    riskweave narrate --limit 5
    riskweave report
    riskweave dashboard
"""
import os
import shutil
import subprocess
import sys
import tempfile

import click
from rich.console import Console
from rich.table import Table

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ingestion.db import get_connection
from ingestion import parse_sbom, parse_vulns, parse_workloads_rbac
from correlation import toxic_combinations

console = Console()


def _require_tool(name: str):
    if shutil.which(name) is None:
        console.print(f"[red]'{name}' not found on PATH.[/red] Install it and try again.")
        sys.exit(1)


def _run(cmd: list, **kwargs):
    console.print(f"[dim]$ {' '.join(cmd)}[/dim]")
    return subprocess.run(cmd, check=True, **kwargs)


@click.group()
def cli():
    """RiskWeave -- open-source correlation engine for K8s + supply chain risk."""
    pass


@cli.command("init-db")
def init_db():
    """Apply schema.sql against the configured Postgres database."""
    schema_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")
    conn = get_connection()
    try:
        with open(schema_path, encoding="utf-8") as f:
            sql = f.read()
        with conn.cursor() as cur:
            cur.execute(sql)
        conn.commit()
        console.print("[green]Schema applied successfully.[/green]")
    finally:
        conn.close()


@cli.command("scan-image")
@click.option("--image", required=True, help="Image reference, e.g. myapp:1.2.3")
def scan_image(image):
    """Scan an image with Syft + Grype and load results into RiskWeave."""
    _require_tool("syft")
    _require_tool("grype")

    with tempfile.TemporaryDirectory() as tmp:
        sbom_path = os.path.join(tmp, "sbom.json")
        vulns_path = os.path.join(tmp, "vulns.json")

        console.print(f"[cyan]Generating SBOM for {image}...[/cyan]")
        with open(sbom_path, "w", encoding="utf-8") as f:
            _run(["syft", image, "-o", "syft-json"], stdout=f)

        console.print(f"[cyan]Scanning {image} for vulnerabilities...[/cyan]")
        with open(vulns_path, "w", encoding="utf-8") as f:
            _run(["grype", image, "-o", "json"], stdout=f)

        conn = get_connection()
        try:
            image_id = parse_sbom.upsert_image(conn, image)
            n_deps = parse_sbom.load_sbom(conn, image_id, sbom_path)
            n_vulns, n_skipped = parse_vulns.load_vulns(conn, image_id, vulns_path)
        finally:
            conn.close()

        console.print(f"[green]Loaded {n_deps} dependencies, {n_vulns} vulnerabilities "
                       f"({n_skipped} skipped) for {image}[/green]")


@cli.command("load-k8s")
@click.option("--context", default=None, help="kubectl context to use (defaults to current)")
def load_k8s(context):
    """Pull live workload + RBAC state from the current cluster and load it."""
    _require_tool("kubectl")
    kubectl_base = ["kubectl"] + (["--context", context] if context else [])

    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for resource, filename in [
            ("deployments", "deployments.json"),
            ("services", "services.json"),
            ("rolebindings,clusterrolebindings", "bindings.json"),
            ("roles,clusterroles", "roles.json"),
        ]:
            path = os.path.join(tmp, filename)
            console.print(f"[cyan]Pulling {resource}...[/cyan]")
            with open(path, "w", encoding="utf-8") as f:
                _run(kubectl_base + ["get", resource, "-A", "-o", "json"], stdout=f)
            paths[filename] = path

        import json
        with open(paths["deployments.json"], encoding="utf-8") as f:
            deployments_json = json.load(f)
        with open(paths["services.json"], encoding="utf-8") as f:
            services_json = json.load(f)
        with open(paths["bindings.json"], encoding="utf-8") as f:
            bindings_json = json.load(f)
        with open(paths["roles.json"], encoding="utf-8") as f:
            roles_json = json.load(f)

        conn = get_connection()
        try:
            exposed = parse_workloads_rbac.build_exposed_service_set(services_json)
            n_workloads = parse_workloads_rbac.load_workloads(conn, deployments_json, exposed)
            n_rbac = parse_workloads_rbac.load_rbac(conn, bindings_json, roles_json)
        finally:
            conn.close()

        console.print(f"[green]Loaded {n_workloads} workloads, {n_rbac} RBAC bindings[/green]")


@cli.command("correlate")
def correlate():
    """Run the correlation engine against everything loaded so far."""
    conn = get_connection()
    try:
        n = toxic_combinations.run_correlation(conn)
        console.print(f"[green]Wrote {n} correlated findings.[/green]")
    finally:
        conn.close()
    _print_report(limit=10)


@cli.command("narrate")
@click.option("--limit", default=5, help="Number of top findings to generate narratives for")
def narrate(limit):
    """Generate AI plain-English narratives for the top unresolved findings."""
    if not os.environ.get("OPENAI_API_KEY"):
        console.print("[red]OPENAI_API_KEY not set in your environment/.env file.[/red]")
        sys.exit(1)

    from ai_layer import risk_narrative
    conn = get_connection()
    try:
        findings = risk_narrative.fetch_unresolved(conn, limit)
        if not findings:
            console.print("[yellow]No unresolved findings above the score threshold yet. "
                           "Run 'riskweave correlate' first.[/yellow]")
            return
        for f in findings:
            console.print(f"\n[bold]{f['namespace']}/{f['workload_name']}[/bold] "
                           f"(score {f['risk_score']:.1f})")
            narrative_text = risk_narrative.generate_narrative(f)
            console.print(narrative_text)
            risk_narrative.save_narrative(conn, f["id"], narrative_text)
    finally:
        conn.close()


def _print_report(limit: int = 10):
    conn = get_connection()
    try:
        rows = toxic_combinations.top_findings(conn, limit)
    finally:
        conn.close()

    if not rows:
        console.print("[yellow]No findings yet. Run 'riskweave correlate' first.[/yellow]")
        return

    table = Table(title="RiskWeave — Top Toxic Combinations")
    table.add_column("Score", justify="right", style="bold")
    table.add_column("Workload")
    table.add_column("MITRE Technique")
    table.add_column("Why", overflow="fold")

    for row in rows:
        score = row["risk_score"]
        color = "red" if score >= 8 else "yellow" if score >= 5 else "white"
        table.add_row(
            f"[{color}]{score:.1f}[/{color}]",
            f"{row['namespace']}/{row['workload_name']}",
            row["mitre_technique"] or "-",
            row["reasoning"],
        )
    console.print(table)


@cli.command("report")
@click.option("--limit", default=10, help="Number of top findings to show")
def report(limit):
    """Print the current top findings as a table (no re-correlation, just reads what's stored)."""
    _print_report(limit)


@cli.command("dashboard")
@click.option("--port", default=5050, help="Port to serve the dashboard on")
@click.option("--host", default="127.0.0.1", help="Host to bind to")
def dashboard(port, host):
    """Launch the web dashboard."""
    os.environ.setdefault("FLASK_RUN_PORT", str(port))
    from dashboard.app import app
    console.print(f"[green]Dashboard running at http://{host}:{port}[/green]")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    cli()
