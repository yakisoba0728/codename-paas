-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- 0006 used a different key and an extra check when upgrading the original schema.
-- Keep the canonical transition key on downgrade as well, so 0006 preserves
-- observed A→B→A transitions instead of restoring SHA uniqueness.
-- +goose StatementBegin
DO $transition_key$
BEGIN
    IF EXISTS (SELECT FROM pg_constraint
            WHERE conrelid = 'trigger_observations'::regclass AND conname = 'trigger_observation_transition') THEN
        ALTER TABLE trigger_observations RENAME CONSTRAINT trigger_observation_transition
            TO trigger_observations_org_id_source_id_source_ref_transition_key;
    END IF;
END
$transition_key$;
-- +goose StatementEnd
ALTER TABLE trigger_observation_heads DROP CONSTRAINT IF EXISTS trigger_observation_heads_source_ref_check;
ALTER POLICY tenant_scope ON trigger_observation_heads TO codename_api, codename_worker, codename_signer, codename_recovery;

ALTER TABLE trigger_observation_heads
    DROP COLUMN lookup_started_at,
    ALTER COLUMN head_sha DROP NOT NULL,
    ALTER COLUMN transition_no DROP NOT NULL,
    ADD COLUMN lookup_fence seq_no NOT NULL DEFAULT 0,
    ADD COLUMN lookup_expires_at timestamptz,
    ADD COLUMN lookup_again boolean NOT NULL DEFAULT false,
    ADD COLUMN etag text NOT NULL DEFAULT '' CHECK (octet_length(etag) <= 1024),
    ADD CONSTRAINT trigger_head_observation_pair CHECK ((head_sha IS NULL) = (transition_no IS NULL)),
    ADD CONSTRAINT trigger_head_requery_requires_fence CHECK (NOT lookup_again OR lookup_expires_at IS NOT NULL),
    ADD CONSTRAINT trigger_head_etag_requires_sha CHECK (head_sha IS NOT NULL OR etag = ''),
    ADD CONSTRAINT trigger_lookup_source FOREIGN KEY (org_id, source_id)
        REFERENCES source_connections (org_id, id) ON DELETE CASCADE;
GRANT UPDATE (lookup_fence, lookup_expires_at, lookup_again, etag) ON trigger_observation_heads TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE trigger_observation_heads NO FORCE ROW LEVEL SECURITY;
DELETE FROM trigger_observation_heads WHERE head_sha IS NULL;
ALTER TABLE trigger_observation_heads
    DROP CONSTRAINT trigger_lookup_source,
    DROP CONSTRAINT trigger_head_observation_pair,
    ADD COLUMN lookup_started_at timestamptz NOT NULL DEFAULT now(),
    ALTER COLUMN head_sha SET NOT NULL,
    ALTER COLUMN transition_no SET NOT NULL,
    DROP COLUMN etag,
    DROP COLUMN lookup_again,
    DROP COLUMN lookup_expires_at,
    DROP COLUMN lookup_fence;
ALTER TABLE trigger_observation_heads ALTER COLUMN lookup_started_at DROP DEFAULT;
ALTER TABLE trigger_observation_heads FORCE ROW LEVEL SECURITY;
GRANT UPDATE (lookup_started_at) ON trigger_observation_heads TO codename_api;
