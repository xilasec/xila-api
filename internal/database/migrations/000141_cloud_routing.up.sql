-- Cloud routing: an organization-wide cloud posture export (Security Command
-- Center) is uploaded into one router project, and each finding is filed in
-- the project that owns the resource it is about: the project an asset key
-- of the resource belongs to (the image CI scanned there), else the project
-- an admin route names for the resource's cloud project or folder, else the
-- router itself.
ALTER TABLE projects ADD COLUMN cloud_router BOOLEAN NOT NULL DEFAULT false;

-- A scan a router filed in another project names the router.
ALTER TABLE scans ADD COLUMN routed_from UUID REFERENCES projects (id) ON DELETE SET NULL;
CREATE INDEX idx_scans_routed_from ON scans (routed_from) WHERE routed_from IS NOT NULL;

CREATE TABLE cloud_routes (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    router_project_id UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('gcp_project', 'gcp_folder')),
    value             TEXT NOT NULL CHECK (value <> ''),
    project_id        UUID NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (router_project_id, kind, value),
    CHECK (project_id <> router_project_id)
);

-- A route never crosses organizations. (A project that doesn't exist is the
-- foreign key's to refuse.)
CREATE FUNCTION cloud_routes_same_org() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    router_org UUID := (SELECT t.org_id FROM projects p JOIN teams t ON t.id = p.team_id WHERE p.id = NEW.router_project_id);
    target_org UUID := (SELECT t.org_id FROM projects p JOIN teams t ON t.id = p.team_id WHERE p.id = NEW.project_id);
BEGIN
    IF router_org IS NOT NULL AND target_org IS NOT NULL AND router_org <> target_org THEN
        RAISE EXCEPTION 'a cloud route stays in its router''s organization' USING ERRCODE = 'check_violation',
            CONSTRAINT = 'cloud_routes_same_org';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER cloud_routes_same_org BEFORE INSERT OR UPDATE ON cloud_routes
    FOR EACH ROW EXECUTE FUNCTION cloud_routes_same_org();
