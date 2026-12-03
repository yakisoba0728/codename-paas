-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE mfa_consumptions
    ADD COLUMN action text CHECK (length(action) BETWEEN 1 AND 96),
    ADD COLUMN action_intent_digest sha256_digest,
    ADD CHECK ((action IS NULL) = (action_intent_digest IS NULL));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE mfa_consumptions DROP COLUMN action_intent_digest, DROP COLUMN action;
