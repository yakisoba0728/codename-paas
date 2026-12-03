-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE operation_steps
    ADD COLUMN provider_attempt integer,
    ADD COLUMN provider_attempt_started_at timestamptz,
    ADD CONSTRAINT provider_attempt_fence CHECK (
        (provider_attempt IS NULL)=(provider_attempt_started_at IS NULL)
        AND (provider_attempt IS NULL OR provider_attempt BETWEEN 1 AND attempt)
    );
GRANT UPDATE (provider_attempt,provider_attempt_started_at) ON operation_steps TO codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE UPDATE (provider_attempt,provider_attempt_started_at) ON operation_steps FROM codename_worker;
ALTER TABLE operation_steps DROP CONSTRAINT provider_attempt_fence,
    DROP COLUMN provider_attempt_started_at, DROP COLUMN provider_attempt;
