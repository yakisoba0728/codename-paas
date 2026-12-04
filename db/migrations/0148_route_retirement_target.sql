-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

GRANT SELECT (target_id, resource_id, resource_generation, role, authorized_action)
    ON step_signing_intents TO codename_api;
CREATE INDEX signing_edge_route_history ON step_signing_intents (org_id, resource_id, resource_generation)
    WHERE role = 'edge' AND authorized_action = 'ApplyRoute';

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

DROP INDEX signing_edge_route_history;
REVOKE SELECT (target_id, resource_id, resource_generation, role, authorized_action)
    ON step_signing_intents FROM codename_api;
