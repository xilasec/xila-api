-- Build provenance looked up per image build (internal/provenance): the
-- repository it names ("" = none), from which source, or why it couldn't be
-- read. A build is looked up again after PROVENANCE_RECHECK.
CREATE TABLE provenance_checks (
    digest     text PRIMARY KEY,
    asset_id   uuid REFERENCES assets (id) ON DELETE CASCADE,
    repo_url   text NOT NULL DEFAULT '',
    source     text NOT NULL DEFAULT '',
    error      text NOT NULL DEFAULT '',
    checked_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_provenance_checks_asset ON provenance_checks (asset_id);
