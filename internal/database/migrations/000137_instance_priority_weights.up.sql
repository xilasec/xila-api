-- Instance-wide priority weights: an admin's override of the shipped
-- defaults (domain.DefaultWeights) for every project, which a project's own
-- override (projects.priority_weights) refines field by field. NULL = the
-- shipped defaults. Validated by the API (domain.Weights.Validate) against
-- every project's override, so no merged set ever fails validation.
CREATE TABLE IF NOT EXISTS priority_settings (
    id         BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    weights    JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO priority_settings DEFAULT VALUES ON CONFLICT DO NOTHING;

-- project_priority_weights is what a project's priorities are computed with:
-- the instance override, then the project's own, merged key by key (NULL when
-- neither sets anything: domain.WeightsFromJSON reads that as the defaults).
-- Every writer of findings.priority reads it, so the layers can't disagree.
CREATE OR REPLACE FUNCTION project_priority_weights(pid UUID) RETURNS JSONB
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NULLIF(
        COALESCE((SELECT weights FROM priority_settings), '{}'::jsonb)
        || COALESCE((SELECT priority_weights FROM projects WHERE id = pid), '{}'::jsonb),
        '{}'::jsonb)
$$;

-- A project override used to be stored complete (every field, the defaults
-- included), which would pin those fields against any instance override.
-- Keep only what differs from the shipped defaults (domain.DefaultWeights);
-- NULL when nothing does.
UPDATE projects p SET priority_weights = NULLIF(
    (SELECT COALESCE(jsonb_object_agg(k, v), '{}'::jsonb)
     FROM jsonb_each(p.priority_weights) AS e(k, v)
     WHERE v IS DISTINCT FROM ('{"critical":15,"high":7,"medium":3,"low":1,"info":0,"kev":3,"epss_slope":2,
                                "weaponized":2.5,"poc":1.5,"transitive":0.8,"dev":0.25,"optional":0.5,
                                "internet":1.25,"isolated":0.75}'::jsonb -> k)),
    '{}'::jsonb)
WHERE priority_weights IS NOT NULL AND jsonb_typeof(priority_weights) = 'object';
