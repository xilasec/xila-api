-- The last EPSS score FIRST.org published for each CVE a finding references.
-- The enrichment schedule refreshes it; ingest stamps a new finding from it
-- (with the stored KEV catalogs) so its priority is exploit-aware the moment
-- it lands, not at the next scheduled run.
CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id     TEXT PRIMARY KEY,
    epss       REAL NOT NULL CHECK (epss >= 0 AND epss <= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
