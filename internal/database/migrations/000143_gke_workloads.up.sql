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
-- On a kubernetes asset, deployed_source is the connector that created it
-- for a workload: its pull removes it once the workload is gone and nothing
-- else (findings, scans, relations) holds it.

-- The connector whose pull made a deployed_as relation; its next pull
-- removes the relation once the build no longer runs there. A relation a
-- person made has none and is never removed.
ALTER TABLE asset_relations
    ADD COLUMN deployed_source UUID REFERENCES connectors (id) ON DELETE CASCADE;
CREATE INDEX idx_asset_relations_deployed_source ON asset_relations (deployed_source) WHERE deployed_source IS NOT NULL;
CREATE INDEX idx_assets_deployed_source ON assets (deployed_source) WHERE deployed_source IS NOT NULL;

ALTER TABLE connectors DROP CONSTRAINT connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('dependency-track', 'defectdojo', 'snyk-api', 'github', 'gitlab', 'wiz', 'tenable',
                     'aws-security-hub', 'microsoft-defender', 'qualys', 'trivy-operator', 'gcp-scc-api',
                     'gke-workloads'));
