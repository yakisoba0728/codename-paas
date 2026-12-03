-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
GRANT SELECT (trust_generation) ON recovery_states TO codename_api;
GRANT SELECT (installation_id, cause, stage, trust_generation) ON recovery_states TO codename_worker, codename_signer;
ALTER POLICY recovery_state_read ON recovery_states TO codename_api, codename_worker, codename_signer, codename_recovery;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER POLICY recovery_state_read ON recovery_states TO codename_api, codename_recovery;
REVOKE SELECT (installation_id, cause, stage, trust_generation) ON recovery_states FROM codename_worker, codename_signer;
REVOKE SELECT (trust_generation) ON recovery_states FROM codename_api;
