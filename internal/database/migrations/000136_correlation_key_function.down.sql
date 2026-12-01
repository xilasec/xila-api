-- The keys stay as computed; the Go pass recomputes them on the next ingest.
DROP FUNCTION IF EXISTS finding_correlation_key(TEXT[], TEXT, TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TEXT);
DROP FUNCTION IF EXISTS finding_package_key(TEXT, TEXT);
