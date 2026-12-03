-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE mfa_challenges
    ADD COLUMN credential_generation generation_no,
    ADD COLUMN trust_generation generation_no,
    ADD COLUMN bootstrap_token_mac sha256_digest,
    ADD FOREIGN KEY (installation_id, bootstrap_token_mac)
        REFERENCES bootstrap_tokens (installation_id, token_mac);

ALTER TABLE confirmation_tokens
    ADD COLUMN credential_generation generation_no;

CREATE POLICY internal_session_lookup ON human_sessions FOR SELECT TO codename_api
    USING (id::text = current_setting('app.session_id', true));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP POLICY internal_session_lookup ON human_sessions;
ALTER TABLE confirmation_tokens DROP COLUMN credential_generation;
ALTER TABLE mfa_challenges DROP COLUMN bootstrap_token_mac, DROP COLUMN trust_generation, DROP COLUMN credential_generation;
