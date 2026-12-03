-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE trigger_observation_heads
    DROP COLUMN lookup_started_at,
    ALTER COLUMN head_sha DROP NOT NULL,
    ALTER COLUMN transition_no DROP NOT NULL,
    ADD COLUMN lookup_fence seq_no NOT NULL DEFAULT 0,
    ADD COLUMN lookup_expires_at timestamptz,
    ADD COLUMN lookup_again boolean NOT NULL DEFAULT false,
    ADD COLUMN etag text NOT NULL DEFAULT '' CHECK (octet_length(etag) <= 1024),
    ADD CHECK ((head_sha IS NULL) = (transition_no IS NULL)),
    ADD CHECK (NOT lookup_again OR lookup_expires_at IS NOT NULL),
    ADD CHECK (head_sha IS NOT NULL OR etag = ''),
    ADD CONSTRAINT trigger_lookup_source FOREIGN KEY (org_id, source_id)
        REFERENCES source_connections (org_id, id) ON DELETE CASCADE;
GRANT UPDATE (lookup_fence, lookup_expires_at, lookup_again, etag) ON trigger_observation_heads TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE trigger_observation_heads NO FORCE ROW LEVEL SECURITY;
DELETE FROM trigger_observation_heads WHERE head_sha IS NULL;
ALTER TABLE trigger_observation_heads
    DROP CONSTRAINT trigger_lookup_source,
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
