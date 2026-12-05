-- A repository project owns the images built from it (internal/ownership).

-- repo_key is a repository URL reduced to host/path: scheme, user info, a
-- trailing ".git" or slash and letter case dropped, and the scp-like
-- "git@host:owner/repo" read as host/owner/repo. The one definition: Go passes
-- raw URLs and compares repo_key() results in SQL.
CREATE FUNCTION repo_key(url text) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE RETURNS NULL ON NULL INPUT AS $$
    SELECT regexp_replace(
               regexp_replace(
                   regexp_replace(lower(btrim(url)), '^(git\+)?([a-z][a-z0-9+.-]*://)?([^@/]+@)?', ''),
                   '^([^/:]+):(?![0-9]+(/|$))', '\1/'),
               '(\.git)?/*$', '')
$$;

ALTER TABLE projects ADD COLUMN repo_key text GENERATED ALWAYS AS (repo_key(repo_url)) STORED;
CREATE INDEX idx_projects_repo_key ON projects (repo_key) WHERE repo_key <> '';

-- The repository the upload's CI job ran in (xila upload sends it).
ALTER TABLE scans ADD COLUMN repo_url text NOT NULL DEFAULT '';

-- Why an asset is in its project: the signal that put it there (ci: the CI
-- job of the project's repository scanned it; label: the image's
-- org.opencontainers.image.source; provenance: its build provenance; manual:
-- a person moved it, which automation never overrides) and the evidence.
ALTER TABLE assets
    ADD COLUMN owner_source text NOT NULL DEFAULT ''
        CHECK (owner_source IN ('', 'ci', 'label', 'provenance', 'manual')),
    ADD COLUMN owner_evidence text NOT NULL DEFAULT '',
    ADD COLUMN owner_changed_at timestamptz;

-- A finding moved with its asset to another project: "project" history.
ALTER TABLE finding_events DROP CONSTRAINT finding_events_kind_check;
ALTER TABLE finding_events ADD CONSTRAINT finding_events_kind_check
    CHECK (kind IN ('vex', 'created', 'status', 'severity', 'assignee', 'comment', 'attachment', 'assessment',
                    'tags', 'custom_field', 'duplicate', 'project'));
