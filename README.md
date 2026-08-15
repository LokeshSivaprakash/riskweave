# RiskWeave

**An open-source correlation engine for Kubernetes + software supply chain risk.**

> Status: early / active development (Week 1 of the build). Core schema and
> ingestion pipeline are working end to end against a local cluster. AI
> narrative layer and admission-control enforcement are functional but not
> yet hardened. See [Roadmap](#roadmap) for what's real today vs. planned.

## The problem

Point-in-time scanners are excellent at telling you isolated facts:

- Trivy/Grype: "this package has a critical CVE"
- kube-bench: "this cluster fails CIS benchmark check 5.2.5"
- Your RBAC config: "this service account has wildcard permissions"

None of those facts, alone, is usually urgent. **The combination is what
attackers actually exploit.** Real-world Kubernetes breaches overwhelmingly
follow the same pattern: a vulnerable or exposed workload, running with more
privilege than it needs, whose compromise cascades into full cluster or
cloud account takeover via an over-permissive service account.

Commercial platforms (Wiz, Snyk, etc.) built entire businesses on exactly
this correlation. There isn't a solid open-source equivalent that connects
dependency-level findings to Kubernetes exposure and RBAC context in one
graph. RiskWeave is an attempt to build that piece, in the open.

## What it does

1. **Ingests** SBOM (Syft) and vulnerability (Grype) data per image, plus
   live cluster state (workload security context, RBAC bindings, service
   exposure) via `kubectl`.
2. **Correlates** them in Postgres: which vulnerable dependencies live in
   workloads that are *also* publicly exposed, privileged, or bound to
   over-permissive roles.
3. **Scores and explains** each finding — not just CVSS, but a context-aware
   priority score, plus an AI-generated plain-English explanation of the
   actual attack path and a concrete remediation plan.
4. **Enforces** the worst patterns at admission time via a Kyverno policy,
   and blocks them in CI before merge via a GitHub Actions pipeline.

RiskWeave deliberately does **not** reimplement scanning — Trivy, Grype,
and kube-bench already do that well. It's the correlation and prioritization
layer that sits on top.

## Architecture

```
 SBOM (Syft) ──┐
 Vulns (Grype)─┼──► Postgres (asset/risk graph) ──► Correlation engine ──► toxic_combinations
 K8s state ────┘         (schema.sql)              (correlation/)              │
 (kubectl/kube-bench)                                                          ▼
                                                                    AI narrative (OpenAI API)
                                                                          │
                                                       ┌──────────────────┴───────────────────┐
                                                       ▼                                       ▼
                                        Kyverno policy (admission-time block)    GitHub Action (CI gate)
```

## Quick start (CLI)

```bash
git clone <this repo>
cd riskweave
cp .env.example .env   # fill in OPENAI_API_KEY
docker compose up -d   # starts Postgres

pip install -r requirements.txt
python cli.py init-db  # applies schema.sql

python cli.py scan-image --image myapp:latest   # runs syft + grype + loads results
python cli.py load-k8s                          # pulls live kubectl state + loads it
python cli.py correlate                         # runs the correlation engine, prints top risks
python cli.py narrate --limit 5                  # AI narratives for top findings (needs OPENAI_API_KEY)
python cli.py report                             # re-print current findings anytime
python cli.py dashboard                          # launches the web dashboard at localhost:5050
```

Each `ingestion/*.py` and `correlation/toxic_combinations.py` script can still
be run standalone too (useful in CI, see `.github/workflows/scan.yml`) — the
CLI is a convenience wrapper around the same underlying functions, not a
separate implementation.

## Web dashboard

```bash
python cli.py dashboard
# open http://127.0.0.1:5050
```

Shows summary stats (workloads scanned, high-severity CVEs, toxic
combinations, critical findings), a filterable/sortable findings table, and
lets you mark findings resolved. It's server-rendered Flask + Jinja —
no build step, no JS framework — since the point of this project is the
correlation logic underneath, not the frontend.

## Try the full demo

Don't want to wire up your own cluster yet? `demo/` has a self-contained
`kind` cluster with two intentionally contrasted workloads (one vulnerable
+ exposed + over-privileged, one hardened) so you can see the correlation
engine's output end to end in about 10 minutes. See
[`demo/DEMO_WALKTHROUGH.md`](demo/DEMO_WALKTHROUGH.md).

## Roadmap

- [x] Schema for the asset/risk graph
- [x] Syft/Grype ingestion
- [x] Live workload + RBAC ingestion
- [x] Correlation scoring engine
- [x] AI narrative generation
- [x] Example Kyverno enforcement policy
- [x] GitHub Actions CI gate
- [x] Reference cluster + reproducible attack scenario walkthrough (demo — see `demo/`)
- [x] Unified CLI (`cli.py`)
- [x] Web dashboard (`dashboard/`)
- [ ] EPSS/KEV enrichment for exploit-likelihood scoring
- [ ] MITRE ATT&CK for Containers mapping expanded beyond the current 3 techniques
- [ ] Helm chart for one-command cluster deployment

## Why this exists

Kubernetes misconfigurations are now a leading cause of real breaches —
industry reporting through 2026 consistently points to over-privileged
service accounts, exposed API servers, and privileged containers as the
common thread, often chained with a vulnerable or exploitable dependency
inside the workload. This project exists because that correlation shouldn't
require a five- or six-figure annual license to see.

## Contributing

Early days — issues and PRs welcome, especially around the scoring
methodology (see `correlation/toxic_combinations.py`, weights are
intentionally transparent and meant to be argued with) and the MITRE
technique mapping.

## Author

**Lokesh Sivaprakash**

Built as an open-source project to tackle a real industry problem: the gap between "we run a vulnerability scanner" and "we know which findings are actually reachable and dangerous." Feedback, issues, and PRs are welcome.

## License

MIT — see [LICENSE](LICENSE).
