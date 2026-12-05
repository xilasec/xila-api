-- Asset identity keys: every canonical name an asset can be found by
-- (internal/assetkey), so a CI image scan, a Security Command Center finding
-- and a host scanner naming the same image or machine differently resolve to
-- one asset and deduplicate. image:<registry>/<repository>,
-- digest:sha256:<hex>, gce:<project>/<zone>/<instance>, host:<name>,
-- resource:<cloud resource name>, or <type>:<identifier> for other types.
-- A key belongs to at most one asset per project.
ALTER TABLE assets ADD CONSTRAINT assets_id_project_key UNIQUE (id, project_id);

CREATE TABLE asset_keys (
    project_id UUID NOT NULL,
    asset_id   UUID NOT NULL,
    key        TEXT NOT NULL CHECK (key <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, key),
    FOREIGN KEY (asset_id, project_id) REFERENCES assets (id, project_id) ON DELETE CASCADE
);
CREATE INDEX idx_asset_keys_asset ON asset_keys (asset_id);
CREATE INDEX idx_asset_keys_key ON asset_keys (key);

-- The digests of the image build its latest image scan saw (repo digests,
-- manifest digest). A registry report about the image counts only for these
-- builds, so findings of an old build still in the registry don't keep the
-- image's findings open.
ALTER TABLE assets ADD COLUMN current_digests TEXT[] NOT NULL DEFAULT '{}';
