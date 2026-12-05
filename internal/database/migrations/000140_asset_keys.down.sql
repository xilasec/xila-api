ALTER TABLE assets DROP COLUMN IF EXISTS current_digests;
DROP TABLE IF EXISTS asset_keys;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_id_project_key;
