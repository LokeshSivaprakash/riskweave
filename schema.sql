-- RiskWeave core schema
-- Models the graph: container image -> dependency -> CVE
--                    deployment -> pod -> service account -> RBAC -> network exposure
-- The goal is not to store scanner output verbatim. It's to normalize enough
-- that we can JOIN across "what's vulnerable" and "what's exposed/privileged"
-- in a single query. That JOIN is the product.

CREATE TABLE IF NOT EXISTS scans (
    id              SERIAL PRIMARY KEY,
    scan_type       TEXT NOT NULL,          -- 'sbom' | 'vuln' | 'k8s_config'
    source_tool     TEXT NOT NULL,          -- 'syft' | 'grype' | 'trivy' | 'kube-bench'
    target          TEXT NOT NULL,          -- image ref or cluster/namespace name
    raw_output_path TEXT,                   -- where the original JSON is kept, for audit
    created_at      TIMESTAMPTZ DEFAULT now()
);

-- One row per container image we've seen
CREATE TABLE IF NOT EXISTS images (
    id              SERIAL PRIMARY KEY,
    image_ref        TEXT UNIQUE NOT NULL,   -- e.g. registry/app:sha256...
    first_seen       TIMESTAMPTZ DEFAULT now(),
    last_scanned     TIMESTAMPTZ
);

-- Dependencies found inside an image via SBOM (Syft)
CREATE TABLE IF NOT EXISTS dependencies (
    id              SERIAL PRIMARY KEY,
    image_id        INTEGER REFERENCES images(id) ON DELETE CASCADE,
    package_name    TEXT NOT NULL,
    version         TEXT NOT NULL,
    ecosystem       TEXT,                   -- 'npm' | 'pypi' | 'go' | 'apk' | etc.
    UNIQUE (image_id, package_name, version)
);

-- Vulnerabilities found against a dependency (Grype / OSV)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id              SERIAL PRIMARY KEY,
    dependency_id   INTEGER REFERENCES dependencies(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    severity        TEXT,                   -- 'critical' | 'high' | 'medium' | 'low'
    cvss_score      NUMERIC,
    fixed_version   TEXT,
    epss_score      NUMERIC,                -- exploit prediction score, optional enrichment
    UNIQUE (dependency_id, cve_id)
);

-- K8s workloads (deployments/pods) that run a given image
CREATE TABLE IF NOT EXISTS workloads (
    id                  SERIAL PRIMARY KEY,
    namespace           TEXT NOT NULL,
    workload_name        TEXT NOT NULL,
    workload_kind         TEXT,               -- Deployment | StatefulSet | DaemonSet
    image_id             INTEGER REFERENCES images(id),
    service_account_name  TEXT,
    is_privileged         BOOLEAN DEFAULT FALSE,
    runs_as_root          BOOLEAN DEFAULT FALSE,
    host_network          BOOLEAN DEFAULT FALSE,
    host_path_mounts      BOOLEAN DEFAULT FALSE,
    publicly_exposed      BOOLEAN DEFAULT FALSE,  -- LoadBalancer/NodePort/Ingress present
    last_scanned          TIMESTAMPTZ DEFAULT now(),
    UNIQUE (namespace, workload_name)
);

-- RBAC bindings tied to a service account
CREATE TABLE IF NOT EXISTS rbac_bindings (
    id                    SERIAL PRIMARY KEY,
    namespace             TEXT NOT NULL,
    service_account_name  TEXT NOT NULL,
    role_name             TEXT NOT NULL,
    is_cluster_role       BOOLEAN DEFAULT FALSE,
    grants_wildcard       BOOLEAN DEFAULT FALSE,  -- "*" verbs/resources
    grants_secrets_access BOOLEAN DEFAULT FALSE,
    grants_cluster_admin  BOOLEAN DEFAULT FALSE
);

-- Raw CIS benchmark / config findings (kube-bench, Trivy k8s)
CREATE TABLE IF NOT EXISTS config_findings (
    id              SERIAL PRIMARY KEY,
    namespace       TEXT,
    workload_name   TEXT,
    check_id        TEXT NOT NULL,          -- e.g. CIS 5.2.5
    description     TEXT,
    severity        TEXT,
    remediation     TEXT
);

-- Materialized correlation output: this is what the AI layer reads from
-- and what the dashboard displays. Populated by correlation/toxic_combinations.py
CREATE TABLE IF NOT EXISTS toxic_combinations (
    id                  SERIAL PRIMARY KEY,
    workload_id         INTEGER REFERENCES workloads(id),
    vulnerability_id    INTEGER REFERENCES vulnerabilities(id),
    rbac_binding_id     INTEGER REFERENCES rbac_bindings(id),
    risk_score          NUMERIC,             -- computed, not just max(cvss)
    reasoning           TEXT,                -- filled in by ai_layer
    mitre_technique     TEXT,                -- mapped ATT&CK for Containers technique
    detected_at         TIMESTAMPTZ DEFAULT now(),
    resolved            BOOLEAN DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_workload_exposed ON workloads(publicly_exposed);
CREATE INDEX IF NOT EXISTS idx_toxic_score ON toxic_combinations(risk_score DESC);
