#!/usr/bin/env bash
# Runs the full RiskWeave pipeline against the demo kind cluster, start to
# finish. Requires: docker, kind, kubectl, syft, grype, kube-bench (optional),
# and RiskWeave's own Python deps installed (pip install -r requirements.txt).
#
# This does NOT run inside a sandboxed/CI shell without Docker access --
# run it on your own machine.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="$REPO_ROOT/demo"
WORKDIR="$DEMO_DIR/.run"
mkdir -p "$WORKDIR"
cd "$REPO_ROOT"

echo "== 1. Bring up demo cluster =="
if ! kind get clusters | grep -q riskweave-demo; then
  kind create cluster --config "$DEMO_DIR/kind-config.yaml"
else
  echo "Cluster riskweave-demo already exists, reusing it."
fi

echo "== 2. Bring up RiskWeave's Postgres =="
docker compose up -d
sleep 3  # give postgres a moment on first boot

echo "== 3. Apply demo manifests =="
kubectl apply -f "$DEMO_DIR/k8s-manifests/00-overprivileged-rbac.yaml"
kubectl apply -f "$DEMO_DIR/k8s-manifests/01-vulnerable-exposed-workload.yaml"
kubectl apply -f "$DEMO_DIR/k8s-manifests/02-hardened-workload.yaml"

echo "Waiting for workloads to become ready (this pulls juice-shop, may take a minute)..."
kubectl wait --for=condition=available --timeout=180s deployment/checkout-service
kubectl wait --for=condition=available --timeout=180s deployment/internal-worker

echo "== 4. Scan both images with Syft + Grype =="
for IMAGE in "bkimminich/juice-shop:v17.1.0" "nginx:1.25.3"; do
  SAFE_NAME=$(echo "$IMAGE" | tr '/:' '__')
  syft "$IMAGE" -o syft-json > "$WORKDIR/${SAFE_NAME}.sbom.json"
  grype "$IMAGE" -o json > "$WORKDIR/${SAFE_NAME}.vulns.json"
done

echo "== 5. Load SBOM + vuln data =="
python3 ingestion/parse_sbom.py --image "bkimminich/juice-shop:v17.1.0" \
    --sbom-file "$WORKDIR/bkimminich_juice-shop_v17.1.0.sbom.json"
python3 ingestion/parse_vulns.py --image "bkimminich/juice-shop:v17.1.0" \
    --vuln-file "$WORKDIR/bkimminich_juice-shop_v17.1.0.vulns.json"

python3 ingestion/parse_sbom.py --image "nginx:1.25.3" \
    --sbom-file "$WORKDIR/nginx_1.25.3.sbom.json"
python3 ingestion/parse_vulns.py --image "nginx:1.25.3" \
    --vuln-file "$WORKDIR/nginx_1.25.3.vulns.json"

echo "== 6. Pull live cluster state =="
kubectl get deployments -A -o json > "$WORKDIR/deployments.json"
kubectl get services -A -o json > "$WORKDIR/services.json"
kubectl get rolebindings,clusterrolebindings -A -o json > "$WORKDIR/bindings.json"
kubectl get roles,clusterroles -A -o json > "$WORKDIR/roles.json"

python3 ingestion/parse_workloads_rbac.py \
    --deployments "$WORKDIR/deployments.json" \
    --services "$WORKDIR/services.json" \
    --bindings "$WORKDIR/bindings.json" \
    --roles "$WORKDIR/roles.json"

echo "== 7. Run correlation engine =="
python3 correlation/toxic_combinations.py

echo
echo "Demo complete. checkout-service should be scored far above internal-worker"
echo "even though both images have known CVEs -- that gap IS the product."
echo
echo "Next: python3 ai_layer/risk_narrative.py --limit 3   (requires OPENAI_API_KEY)"
