-- The image asset an SBOM describes, resolved by identity (its artifact and
-- digest against asset_keys) before each advisory match and policy run, so
-- the findings an SBOM produces (osv, policy) sit on the same asset as the
-- image scanners' and deduplicate with them.
ALTER TABLE sboms ADD COLUMN asset_id UUID;
ALTER TABLE sboms ADD CONSTRAINT sboms_asset_fk
    FOREIGN KEY (asset_id, project_id) REFERENCES assets (id, project_id) ON DELETE SET NULL (asset_id);
CREATE INDEX idx_sboms_asset ON sboms (asset_id) WHERE asset_id IS NOT NULL;
