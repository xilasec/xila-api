DELETE FROM finding_events WHERE kind = 'project';
ALTER TABLE finding_events DROP CONSTRAINT finding_events_kind_check;
ALTER TABLE finding_events ADD CONSTRAINT finding_events_kind_check
    CHECK (kind IN ('vex', 'created', 'status', 'severity', 'assignee', 'comment', 'attachment', 'assessment',
                    'tags', 'custom_field', 'duplicate'));
ALTER TABLE assets DROP COLUMN IF EXISTS owner_changed_at, DROP COLUMN IF EXISTS owner_evidence, DROP COLUMN IF EXISTS owner_source;
ALTER TABLE scans DROP COLUMN IF EXISTS repo_url;
ALTER TABLE projects DROP COLUMN IF EXISTS repo_key;
DROP FUNCTION IF EXISTS repo_key(text);
