-- The cross-tool dedup key, defined once. finding.Repository.deduplicate calls
-- finding_correlation_key; this migration backfills with it. Before, the Go
-- pass and each backfill migration carried their own copy of the formula.
--
-- Two changes from the formula it replaces (both found replaying real
-- repository histories through four scanners):
--
--  * A Maven package is keyed by group:artifact taken from its purl. Trivy
--    and osv-scanner name it "com.thoughtworks.xstream:xstream", Grype and
--    Syft "xstream" (the group is only in the purl), so one CVE on one
--    package formed two groups and was counted twice.
--  * A dependency advisory without a CVE (GHSA-only, MAL-, PYSEC-, RUSTSEC-,
--    an npm advisory) is keyed by advisory id + package. It had no key, so
--    osv-scanner's MAL-2023-462 and the OSV matcher's were both primaries.

-- finding_package_key is the package part of a dependency finding's key.
CREATE OR REPLACE FUNCTION finding_package_key(package_name TEXT, purl TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT lower(CASE
        WHEN purl LIKE 'pkg:maven/%/%'
            THEN replace(substring(purl FROM '^pkg:maven/([^@?#]+)'), '/', ':')
        ELSE package_name END)
$$;

-- finding_correlation_key: CVE findings key on min CVE plus what the CVE is
-- in (the package, else the location: the same CVE on two hosts is two
-- vulnerabilities); a dependency advisory without a CVE keys on its id plus
-- the package; anything else with a file and a line keys on category + file +
-- line (+ CWE when there is one, so a CWE-bearing and a CWE-less report at the
-- same line never share a key). No key otherwise: no fuzzy title matching.
CREATE OR REPLACE FUNCTION finding_correlation_key(
    cve TEXT[], package_name TEXT, purl TEXT, file_path TEXT, line INTEGER, cwe INTEGER,
    category TEXT, rule_id TEXT, scanner TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN cardinality(cve) > 0 AND package_name <> ''
            THEN lower((SELECT min(c) FROM unnest(cve) c)) || '|' || finding_package_key(package_name, purl)
        WHEN cardinality(cve) > 0 AND file_path <> ''
            THEN lower((SELECT min(c) FROM unnest(cve) c)) || '@' || lower(file_path)
        WHEN cardinality(cve) > 0
            THEN lower((SELECT min(c) FROM unnest(cve) c))
        WHEN category = 'sca' AND scanner <> 'policy' AND package_name <> '' AND rule_id <> ''
            THEN 'adv|' || lower(rule_id) || '|' || finding_package_key(package_name, purl)
        WHEN file_path <> '' AND line IS NOT NULL AND cwe IS NOT NULL
            THEN 'loc|' || category || '|' || lower(file_path) || '|' || line::text || '|' || cwe::text
        WHEN file_path <> '' AND line IS NOT NULL
            THEN 'loc|' || category || '|' || lower(file_path) || '|' || line::text
        END
$$;

-- Backfill, then re-elect every group exactly as the dedup pass does: a
-- location-keyed group collapses only when each member is a different
-- scanner; every other group whenever it has more than one member. A group
-- is (project, version, asset, key): the same CVE in two images of one
-- project is two exposures, never one another's duplicate. Hand-made
-- duplicates (duplicate_manual) and archived findings are left alone.
UPDATE findings SET correlation_key = finding_correlation_key(cve, package_name, purl, file_path, line, cwe, category, rule_id, scanner)
WHERE NOT duplicate_manual
  AND correlation_key IS DISTINCT FROM finding_correlation_key(cve, package_name, purl, file_path, line, cwe, category, rule_id, scanner);

WITH electable AS (
    SELECT * FROM findings
    WHERE correlation_key IS NOT NULL AND status IN ('open', 'confirmed') AND NOT duplicate_manual
      AND archived_at IS NULL
      AND project_id NOT IN (SELECT id FROM projects WHERE archived_at IS NOT NULL)
),
scanner_counts AS (
    SELECT project_id, version_id, asset_id, correlation_key, count(*) AS grp, count(DISTINCT scanner) AS distinct_scanners
    FROM electable GROUP BY project_id, version_id, asset_id, correlation_key
),
ranked AS (
    SELECT id, first_value(id) OVER (
        PARTITION BY project_id, version_id, asset_id, correlation_key ORDER BY priority DESC, created_at ASC, id ASC) AS primary_id
    FROM electable
),
target AS (
    SELECT f.id, CASE
        WHEN sc.grp > 1 AND f.id <> r.primary_id
             AND (f.correlation_key NOT LIKE 'loc|%' OR sc.grp = sc.distinct_scanners)
            THEN r.primary_id
        END AS dup
    FROM findings f
    LEFT JOIN ranked r ON r.id = f.id
    LEFT JOIN scanner_counts sc ON sc.project_id = f.project_id AND sc.version_id = f.version_id
        AND sc.asset_id IS NOT DISTINCT FROM f.asset_id AND sc.correlation_key = f.correlation_key
    WHERE NOT f.duplicate_manual
)
UPDATE findings f SET duplicate_of = t.dup
FROM target t
WHERE f.id = t.id AND f.duplicate_of IS DISTINCT FROM t.dup;
