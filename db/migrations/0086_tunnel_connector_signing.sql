-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (phase, remote_id, observed_generation) ON tunnels TO codename_signer;
GRANT SELECT (isolation_degraded) ON servers TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

REVOKE SELECT (isolation_degraded) ON servers FROM codename_signer;
REVOKE SELECT (phase, remote_id, observed_generation) ON tunnels FROM codename_signer;
