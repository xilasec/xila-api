ALTER TABLE asset_relations DROP COLUMN IF EXISTS deployed_source;
DELETE FROM connectors WHERE kind = 'gke-workloads';
ALTER TABLE connectors DROP CONSTRAINT connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('dependency-track', 'defectdojo', 'snyk-api', 'github', 'gitlab', 'wiz', 'tenable',
                     'aws-security-hub', 'microsoft-defender', 'qualys', 'trivy-operator', 'gcp-scc-api'));
ALTER TABLE assets DROP COLUMN IF EXISTS deployed_at, DROP COLUMN IF EXISTS deployed_source, DROP COLUMN IF EXISTS deployed_digests;
