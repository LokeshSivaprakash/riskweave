"""
Parse live cluster state (workload security context + RBAC bindings) into
RiskWeave. This is the piece that connects "what's vulnerable" (from
parse_sbom.py / parse_vulns.py) to "what's exposed / over-privileged."

Generate the inputs with:
    kubectl get deployments -A -o json > deployments.json
    kubectl get services -A -o json > services.json
    kubectl get rolebindings,clusterrolebindings -A -o json > bindings.json
    kubectl get roles,clusterroles -A -o json > roles.json

Usage:
    python parse_workloads_rbac.py --deployments deployments.json --services services.json \
        --bindings bindings.json --roles roles.json
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ingestion.db import get_connection, record_scan


def build_exposed_service_set(services_json: dict) -> set:
    """Return set of (namespace, selector-match-hint) for LoadBalancer/NodePort services."""
    exposed = set()
    for svc in services_json.get("items", []):
        spec = svc.get("spec", {})
        if spec.get("type") in ("LoadBalancer", "NodePort"):
            ns = svc["metadata"]["namespace"]
            for k, v in (spec.get("selector") or {}).items():
                exposed.add((ns, k, v))
    return exposed


def workload_is_exposed(namespace: str, labels: dict, exposed_selectors: set) -> bool:
    for k, v in (labels or {}).items():
        if (namespace, k, v) in exposed_selectors:
            return True
    return False


def load_workloads(conn, deployments_json: dict, exposed_selectors: set) -> int:
    count = 0
    with conn.cursor() as cur:
        for dep in deployments_json.get("items", []):
            ns = dep["metadata"]["namespace"]
            name = dep["metadata"]["name"]
            labels = dep["metadata"].get("labels", {})
            pod_spec = dep.get("spec", {}).get("template", {}).get("spec", {})
            containers = pod_spec.get("containers", [])

            image_ref = containers[0].get("image") if containers else None
            sa_name = pod_spec.get("serviceAccountName", "default")
            host_network = pod_spec.get("hostNetwork", False)

            is_privileged = False
            runs_as_root = False
            host_path_mounts = bool(pod_spec.get("volumes")) and any(
                v.get("hostPath") for v in pod_spec.get("volumes", [])
            )
            for c in containers:
                sc = c.get("securityContext", {}) or {}
                if sc.get("privileged"):
                    is_privileged = True
                run_as_non_root = sc.get("runAsNonRoot")
                if run_as_non_root is False or (run_as_non_root is None and sc.get("runAsUser") in (0, None)):
                    runs_as_root = True

            image_id = None
            if image_ref:
                cur.execute(
                    """
                    INSERT INTO images (image_ref, last_scanned)
                    VALUES (%s, now())
                    ON CONFLICT (image_ref) DO UPDATE SET last_scanned = now()
                    RETURNING id
                    """,
                    (image_ref,),
                )
                image_id = cur.fetchone()["id"]

            publicly_exposed = workload_is_exposed(ns, labels, exposed_selectors)

            cur.execute(
                """
                INSERT INTO workloads
                    (namespace, workload_name, workload_kind, image_id, service_account_name,
                     is_privileged, runs_as_root, host_network, host_path_mounts, publicly_exposed)
                VALUES (%s, %s, 'Deployment', %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (namespace, workload_name) DO UPDATE SET
                    image_id = EXCLUDED.image_id,
                    service_account_name = EXCLUDED.service_account_name,
                    is_privileged = EXCLUDED.is_privileged,
                    runs_as_root = EXCLUDED.runs_as_root,
                    host_network = EXCLUDED.host_network,
                    host_path_mounts = EXCLUDED.host_path_mounts,
                    publicly_exposed = EXCLUDED.publicly_exposed,
                    last_scanned = now()
                """,
                (ns, name, image_id, sa_name, is_privileged, runs_as_root,
                 host_network, host_path_mounts, publicly_exposed),
            )
            count += 1
    conn.commit()
    return count


def load_rbac(conn, bindings_json: dict, roles_json: dict) -> int:
    # Index roles by (namespace_or_cluster, name) -> rule summary
    role_index = {}
    for role in roles_json.get("items", []):
        kind = role["kind"]  # Role | ClusterRole
        ns = role["metadata"].get("namespace")  # None for ClusterRole
        name = role["metadata"]["name"]
        wildcard = False
        secrets = False
        cluster_admin = (name == "cluster-admin")
        for rule in role.get("rules", []):
            verbs = rule.get("verbs", [])
            resources = rule.get("resources", [])
            if "*" in verbs or "*" in resources:
                wildcard = True
            if "secrets" in resources:
                secrets = True
        role_index[(kind, ns, name)] = {
            "wildcard": wildcard, "secrets": secrets, "cluster_admin": cluster_admin
        }

    count = 0
    with conn.cursor() as cur:
        for binding in bindings_json.get("items", []):
            kind = binding["kind"]  # RoleBinding | ClusterRoleBinding
            ns = binding["metadata"].get("namespace")
            role_ref = binding.get("roleRef", {})
            role_kind = role_ref.get("kind")
            role_name = role_ref.get("name")

            role_info = role_index.get((role_kind, ns if role_kind == "Role" else None, role_name), {})

            for subject in binding.get("subjects", []):
                if subject.get("kind") != "ServiceAccount":
                    continue
                sa_name = subject.get("name")
                sa_ns = subject.get("namespace", ns)

                cur.execute(
                    """
                    INSERT INTO rbac_bindings
                        (namespace, service_account_name, role_name, is_cluster_role,
                         grants_wildcard, grants_secrets_access, grants_cluster_admin)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        sa_ns, sa_name, role_name, kind == "ClusterRoleBinding",
                        role_info.get("wildcard", False),
                        role_info.get("secrets", False),
                        role_info.get("cluster_admin", False),
                    ),
                )
                count += 1
    conn.commit()
    return count


def main():
    parser = argparse.ArgumentParser(description="Load live workload + RBAC state into RiskWeave")
    parser.add_argument("--deployments", required=True)
    parser.add_argument("--services", required=True)
    parser.add_argument("--bindings", required=True)
    parser.add_argument("--roles", required=True)
    args = parser.parse_args()

    with open(args.deployments, encoding="utf-8") as f:
        deployments_json = json.load(f)
    with open(args.services, encoding="utf-8") as f:
        services_json = json.load(f)
    with open(args.bindings, encoding="utf-8") as f:
        bindings_json = json.load(f)
    with open(args.roles, encoding="utf-8") as f:
        roles_json = json.load(f)

    conn = get_connection()
    try:
        record_scan(conn, scan_type="k8s_config", source_tool="kubectl", target="live-cluster")
        exposed = build_exposed_service_set(services_json)
        n_workloads = load_workloads(conn, deployments_json, exposed)
        n_rbac = load_rbac(conn, bindings_json, roles_json)
        print(f"Loaded {n_workloads} workloads, {n_rbac} RBAC bindings")
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
