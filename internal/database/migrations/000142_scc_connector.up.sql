-- Security Command Center connector: pulls an organization's, folder's or
-- project's findings through the gcp-scc parser (scanner "gcp-scc-api").
ALTER TABLE connectors DROP CONSTRAINT connectors_kind_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check
    CHECK (kind IN ('dependency-track', 'defectdojo', 'snyk-api', 'github', 'gitlab', 'wiz', 'tenable',
                     'aws-security-hub', 'microsoft-defender', 'qualys', 'trivy-operator', 'gcp-scc-api'));
