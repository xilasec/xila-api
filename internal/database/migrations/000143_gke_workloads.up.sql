-- GKE workloads: a connector reads which image builds run in the
-- organization's clusters (Cloud Asset Inventory) and records them on the
-- image assets that hold them. A registry's report then counts for the
-- running builds as well as the latest scanned one.
ALTER TABLE assets
    ADD COLUMN deployed_digests TEXT[] NOT NULL DEFAULT '{}',
    -- The connector whose last pull saw them running; its next pull replaces
    -- (or clears) them, another connector's never does.
    ADD COLUMN deployed_source UUID REFERENCES connectors (id) ON DELETE SET NULL,
    ADD COLUMN deployed_at TIMESTAMPTZ;

ALTER TABLE connectors DROP CONSTRAINT connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('dependency-track', 'defectdojo', 'snyk-api', 'github', 'gitlab', 'wiz', 'tenable',
                     'aws-security-hub', 'microsoft-defender', 'qualys', 'trivy-operator', 'gcp-scc-api',
                     'gke-workloads'));
