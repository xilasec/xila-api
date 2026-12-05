-- Restore 000136's functions. The keys stay as computed; the Go pass
-- recomputes them on the next ingest.
DROP FUNCTION IF EXISTS finding_correlation_key(TEXT[], TEXT, TEXT, TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS finding_package_key(TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS finding_source_package(UUID, UUID, TEXT, TEXT, JSONB);
DROP INDEX IF EXISTS idx_findings_os_source;

CREATE FUNCTION finding_package_key(package_name TEXT, purl TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT lower(CASE
        WHEN purl LIKE 'pkg:maven/%/%'
            THEN replace(substring(purl FROM '^pkg:maven/([^@?#]+)'), '/', ':')
        ELSE package_name END)
$$;

CREATE FUNCTION finding_correlation_key(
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
