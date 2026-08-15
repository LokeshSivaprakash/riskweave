# Testing & Evaluating RiskWeave

Thanks for taking a look. This guide gets you from clone to a working
dashboard quickly, then to running it against your own cluster. It also
tells you how to run the automated test suite.

There are three levels, in increasing effort:

1. **See it work in ~2 minutes** — seeded demo data, no cluster needed
2. **Run it against your own cluster** — real scans, real workloads
3. **Run the automated tests** — verify the logic yourself

---

## Prerequisites

- Docker (for the Postgres database, and for the demo cluster if you go that far)
- Python 3.11+
- For level 2 only: `kind` (or any cluster), `kubectl`, `syft`, `grype`

## Level 1 — See it work in ~2 minutes (no cluster)

```bash
git clone <repo-url>
cd riskweave
python -m venv venv && source venv/bin/activate    # Windows: .\venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env

docker compose up -d          # starts Postgres
python cli.py init-db         # creates the schema
python demo/seed_demo_data.py # loads a two-workload demo scenario
python cli.py correlate       # runs the correlation engine
python cli.py dashboard       # open http://127.0.0.1:5050
```

**What you should see:** two workloads. `checkout-service` scores **10.0**
(exposed + privileged + bound to cluster-admin). `internal-worker` scores
**~4.0** — even though it carries an equally-severe CVE — because it's
hardened and not reachable. That score gap, driven by context rather than
raw CVE severity, is the entire point of the tool. Click **View** on a
workload to see its per-CVE breakdown.

> If port 5432 is already in use (you have another Postgres), edit
> `docker-compose.yml` to map `5433:5432`, and set the port in `.env` to
> 5433. On Windows, if you hit a `psycopg2` build error, run
> `pip install "psycopg2-binary>=2.9.10"` first.

## Level 2 — Run against your own cluster

With `kind`, `kubectl`, `syft`, and `grype` installed:

```bash
# point RiskWeave at whatever cluster your kubeconfig currently targets
python cli.py scan-image --image <an-image-running-in-your-cluster>
python cli.py load-k8s        # pulls live workloads + RBAC + service exposure
python cli.py correlate
python cli.py dashboard
```

Or use the bundled throwaway demo cluster (deliberately misconfigured
workloads) — see `demo/DEMO_WALKTHROUGH.md`.

**What to sanity-check:** do the workloads RiskWeave flags as high-risk match
your own intuition about which are actually exposed/over-privileged? The
scoring weights live in `correlation/toxic_combinations.py` and are meant to
be argued with — if a score seems wrong for your environment, that's useful
feedback.

## Level 3 — Run the automated tests

Fast unit tests (no database needed):

```bash
pytest tests/test_scoring.py -v
```

Full suite including database integration tests (parsers + correlation +
the dedup/idempotency guarantees):

```bash
docker run --rm -d -p 5432:5432 \
  -e POSTGRES_DB=riskweave_test -e POSTGRES_USER=riskweave -e POSTGRES_PASSWORD=riskweave \
  --name rw_test_db postgres:16

export RISKWEAVE_TEST_DSN="dbname=riskweave_test user=riskweave password=riskweave host=localhost port=5432"
pytest tests/ -v
```

The integration tests skip automatically if `RISKWEAVE_TEST_DSN` isn't set,
so `pytest tests/` always runs cleanly.

---

## What feedback is most useful

If you're willing to share notes, these are the things worth hearing about:

- **Did setup work?** Where did you get stuck, if anywhere? (The on-ramp is
  the thing most likely to be rough.)
- **Does the scoring match your judgment?** Given a workload you know, does
  its score feel right? Too high, too low?
- **Is the correlation actually useful**, or is it telling you things you'd
  already know from your existing tools?
- **What's missing** that would make this worth using for real?

This is early-stage and open source (MIT). Issues and PRs welcome —
especially on the scoring methodology and the MITRE technique mapping.
