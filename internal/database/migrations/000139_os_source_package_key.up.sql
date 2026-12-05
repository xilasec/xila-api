-- OS package findings deduplicate on the CVE plus the *source* package.
--
-- Replaying ten container images showed that about half of each image's
-- CVEs hit more than one binary package built from one source (libssl3 and
-- libcrypto3 from openssl; busybox, busybox-binsh and ssl_client), each its
-- own finding although one upgrade fixes all of them. Security Command
-- Center names Debian and Ubuntu packages by source (openssl) while Trivy
-- and Grype name the binary (libssl3), so its findings never met theirs. The same CVE in two different *source* packages of one image is
-- rare (4 in ~10,500: nghttp2 and nginx for HTTP/2 rapid reset) and is
-- genuinely two fixes, so those stay two findings.
--
-- The source package comes from the report (metadata.source_package: Trivy's
-- package list, Grype's upstream, SCC's Debian/Ubuntu names). When a report
-- doesn't name it (SCC on an RPM distribution, a Trivy report without its
-- package list), it is taken from another finding on the same asset and
-- package that does; failing that, the binary name is the key, as before.

DROP FUNCTION finding_correlation_key(TEXT[], TEXT, TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TEXT);
DROP FUNCTION finding_package_key(TEXT, TEXT);

-- finding_package_key is the package part of a dependency finding's key: a
-- Maven package's group:artifact from its purl, an OS package's source
-- package when known, else the package name.
CREATE FUNCTION finding_package_key(package_name TEXT, purl TEXT, source_package TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT lower(CASE
        WHEN purl LIKE 'pkg:maven/%/%'
            THEN replace(substring(purl FROM '^pkg:maven/([^@?#]+)'), '/', ':')
        WHEN purl ~ '^pkg:(apk|deb|rpm|alpm)/' AND source_package <> ''
            THEN source_package
        ELSE package_name END)
$$;

-- finding_source_package is an OS finding's source package: the one its
-- report named, else the one another finding on the same asset (or, with no
-- asset, the same project's asset-less findings) names for the same binary
-- package. '' for a non-OS finding or when nothing names it.
CREATE FUNCTION finding_source_package(p_project UUID, p_asset UUID, p_package TEXT, p_purl TEXT, p_metadata JSONB)
RETURNS TEXT LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN p_purl !~ '^pkg:(apk|deb|rpm|alpm)/' THEN ''
        ELSE coalesce(nullif(p_metadata->>'source_package', ''), (
            SELECT min(s.metadata->>'source_package') FROM findings s
            WHERE s.project_id = p_project AND s.asset_id IS NOT DISTINCT FROM p_asset
              AND s.package_name = p_package
              AND s.purl ~ '^pkg:(apk|deb|rpm|alpm)/'
              AND s.metadata->>'source_package' <> ''), '')
        END
$$;

-- The lookup above, per asset and binary package.
CREATE INDEX IF NOT EXISTS idx_findings_os_source ON findings (project_id, package_name)
    WHERE metadata->>'source_package' <> '';

-- finding_correlation_key: unchanged from 000136 but for the source package.
CREATE FUNCTION finding_correlation_key(
    cve TEXT[], package_name TEXT, purl TEXT, source_package TEXT, file_path TEXT, line INTEGER, cwe INTEGER,
    category TEXT, rule_id TEXT, scanner TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN cardinality(cve) > 0 AND package_name <> ''
            THEN lower((SELECT min(c) FROM unnest(cve) c)) || '|' || finding_package_key(package_name, purl, source_package)
        WHEN cardinality(cve) > 0 AND file_path <> ''
            THEN lower((SELECT min(c) FROM unnest(cve) c)) || '@' || lower(file_path)
        WHEN cardinality(cve) > 0
            THEN lower((SELECT min(c) FROM unnest(cve) c))
        WHEN category = 'sca' AND scanner <> 'policy' AND package_name <> '' AND rule_id <> ''
            THEN 'adv|' || lower(rule_id) || '|' || finding_package_key(package_name, purl, source_package)
        WHEN file_path <> '' AND line IS NOT NULL AND cwe IS NOT NULL
            THEN 'loc|' || category || '|' || lower(file_path) || '|' || line::text || '|' || cwe::text
        WHEN file_path <> '' AND line IS NOT NULL
            THEN 'loc|' || category || '|' || lower(file_path) || '|' || line::text
        END
$$;

-- Backfill, then re-elect every group exactly as the dedup pass does (see
-- 000136). Only OS package findings can change key.
UPDATE findings SET correlation_key = finding_correlation_key(cve, package_name, purl,
        finding_source_package(project_id, asset_id, package_name, purl, metadata),
        file_path, line, cwe, category, rule_id, scanner)
WHERE NOT duplicate_manual AND purl ~ '^pkg:(apk|deb|rpm|alpm)/'
  AND correlation_key IS DISTINCT FROM finding_correlation_key(cve, package_name, purl,
        finding_source_package(project_id, asset_id, package_name, purl, metadata),
        file_path, line, cwe, category, rule_id, scanner);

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
