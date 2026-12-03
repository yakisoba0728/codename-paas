-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE trigger_observations ADD COLUMN IF NOT EXISTS transition_no generation_no NOT NULL DEFAULT 1;

-- +goose StatementBegin
DO $migration$
DECLARE old_key name;
BEGIN
    SELECT conname INTO old_key FROM pg_constraint
    WHERE conrelid = 'trigger_observations'::regclass
        AND pg_get_constraintdef(oid) = 'UNIQUE (org_id, source_id, source_ref, observed_sha)';
    IF old_key IS NOT NULL THEN
        ALTER TABLE trigger_observations NO FORCE ROW LEVEL SECURITY;
        WITH numbered AS (
            SELECT org_id, id, row_number() OVER (
                PARTITION BY org_id, source_id, source_ref ORDER BY observed_at, id
            ) AS transition_no
            FROM trigger_observations
        )
        UPDATE trigger_observations o SET transition_no = n.transition_no
        FROM numbered n WHERE (o.org_id, o.id) = (n.org_id, n.id);
        EXECUTE format('ALTER TABLE trigger_observations DROP CONSTRAINT %I', old_key);
        ALTER TABLE trigger_observations ADD CONSTRAINT trigger_observation_transition
            UNIQUE (org_id, source_id, source_ref, transition_no);
        ALTER TABLE trigger_observations ALTER COLUMN transition_no DROP DEFAULT;
        ALTER TABLE trigger_observations FORCE ROW LEVEL SECURITY;
    END IF;
END
$migration$;
-- +goose StatementEnd

CREATE TABLE IF NOT EXISTS trigger_observation_heads (
    org_id uuid NOT NULL,
    source_id uuid NOT NULL,
    source_ref text NOT NULL CHECK (length(source_ref) BETWEEN 1 AND 255),
    head_sha text NOT NULL CHECK (head_sha ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
    transition_no generation_no NOT NULL,
    lookup_started_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, source_id, source_ref),
    FOREIGN KEY (org_id, source_id, source_ref, transition_no)
        REFERENCES trigger_observations (org_id, source_id, source_ref, transition_no)
);
ALTER TABLE trigger_observations NO FORCE ROW LEVEL SECURITY;
ALTER TABLE trigger_observation_heads NO FORCE ROW LEVEL SECURITY;
INSERT INTO trigger_observation_heads (org_id, source_id, source_ref, head_sha, transition_no, lookup_started_at)
SELECT DISTINCT ON (org_id, source_id, source_ref)
    org_id, source_id, source_ref, observed_sha, transition_no, observed_at
FROM trigger_observations
ORDER BY org_id, source_id, source_ref, transition_no DESC
ON CONFLICT DO NOTHING;
ALTER TABLE trigger_observations FORCE ROW LEVEL SECURITY;

ALTER TABLE trigger_observation_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE trigger_observation_heads FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $migration$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_policy WHERE polrelid = 'trigger_observation_heads'::regclass) THEN
        CREATE POLICY tenant_scope ON trigger_observation_heads TO codename_api
            USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
    END IF;
END
$migration$;
-- +goose StatementEnd
GRANT SELECT (transition_no) ON trigger_observations TO codename_api;
GRANT SELECT, INSERT ON trigger_observation_heads TO codename_api;
GRANT UPDATE (head_sha, transition_no, lookup_started_at) ON trigger_observation_heads TO codename_api;
GRANT SELECT ON trigger_observation_heads TO codename_backup;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
-- +goose StatementBegin
DO $migration$
BEGIN
    IF EXISTS (SELECT FROM pg_constraint
            WHERE conrelid = 'trigger_observations'::regclass AND conname = 'trigger_observation_transition') THEN
        DROP TABLE trigger_observation_heads;
        ALTER TABLE trigger_observations ADD UNIQUE (org_id, source_id, source_ref, observed_sha);
        ALTER TABLE trigger_observations DROP COLUMN transition_no;
    END IF;
END
$migration$;
-- +goose StatementEnd
