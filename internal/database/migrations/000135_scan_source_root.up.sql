-- The directory the scanner ran in, as the uploader saw it (CI workspace,
-- repository checkout). Ingest strips it from absolute file paths before
-- fingerprinting, so the same finding keeps its identity, and its triage,
-- when the checkout moves (a new runner, Jenkins' workspace@2, a CI migration).
ALTER TABLE scans ADD COLUMN IF NOT EXISTS source_root TEXT NOT NULL DEFAULT '';
