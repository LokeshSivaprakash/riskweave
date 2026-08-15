# Demo walkthrough: "12 raw findings, 1 that actually matters"

This is the script for the demo — what to run, what to screenshot, and the
narrative arc for a LinkedIn post or short video.

## Prerequisites (install once)

```bash
brew install kind kubectl syft grype        # macOS
# or the equivalent for your OS — see each tool's install docs
docker compose version                       # confirm Docker + compose plugin
```

## Run it

```bash
cd riskweave
cp .env.example .env   # add OPENAI_API_KEY if you want step 4
pip install -r requirements.txt
chmod +x demo/scripts/run_demo.sh
./demo/scripts/run_demo.sh
```

This stands up a local `kind` cluster with two workloads:

- **`checkout-service`** — runs OWASP Juice Shop (intentionally vulnerable),
  `privileged: true`, bound to a service account with a `cluster-admin`
  ClusterRoleBinding, exposed via NodePort. This mirrors the real-world
  pattern behind a large share of Kubernetes breaches: public exposure +
  excess privilege + a vulnerable dependency, all in one workload.
- **`internal-worker`** — runs plain nginx (which will also have some CVEs,
  almost every image does), but scoped RBAC, no privilege, ClusterIP only.

## The moment that makes the demo

After `correlation/toxic_combinations.py` runs, you'll see output like:

```
Top risks:
  [10.0] default/checkout-service -> T1078.004 (Valid Accounts...) -> cluster-wide impact
      CVE-2023-XXXXX (critical) in <package>==<version>; workload is publicly
      exposed (LoadBalancer/NodePort); container runs privileged; service
      account bound to cluster-admin
  [ 4.0] default/internal-worker -> T1610 (Deploy Container)
      CVE-2024-YYYYY (high) in <package>==<version>
```

**That gap — 10.0 vs 4.0 — is the entire pitch.** Both workloads have CVEs.
Only one is an actual attack path. A raw Trivy or Grype scan would list both
CVEs with no way to tell you which one matters this week. This is the
screenshot for the post.

## Then run the AI layer

```bash
python3 ai_layer/risk_narrative.py --limit 1
```

Screenshot the generated narrative for `checkout-service` — it reads like
something a senior analyst wrote at 2am, not a CVSS printout. That's the
second screenshot.

## Suggested LinkedIn post arc (write this yourself, in your own words —
don't post AI-generated copy verbatim, you already know this)

1. The problem, in one line: "Trivy told me both these workloads had CVEs.
   It didn't tell me only one of them could actually take down the cluster."
2. Screenshot #1: the two risk scores side by side.
3. One paragraph on why: exposure + privilege + RBAC context, not just CVSS.
4. Screenshot #2: the AI-generated remediation narrative.
5. Link to the repo, note it's MIT-licensed and early-stage, invite
   contributions on the scoring methodology specifically — that's a good
   way to get real engagement instead of just likes.

## Honesty check before you post

- [ ] The demo actually ran on your machine, not just in theory
- [ ] The score gap is real output, not a mocked example
- [ ] The README's "Status" section still matches what's actually built
- [ ] You can explain the scoring weights in `correlation/toxic_combinations.py`
      out loud, since that's the first thing a technical commenter will ask about
