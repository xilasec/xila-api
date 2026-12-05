DROP TABLE IF EXISTS cloud_routes;
DROP FUNCTION IF EXISTS cloud_routes_same_org();
DROP INDEX IF EXISTS idx_scans_routed_from;
ALTER TABLE scans DROP COLUMN IF EXISTS routed_from;
ALTER TABLE projects DROP COLUMN IF EXISTS cloud_router;
