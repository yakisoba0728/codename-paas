-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
CREATE UNIQUE INDEX agents_one_live_connector_per_target ON agents (org_id, target_id)
    WHERE approved_at IS NOT NULL AND revoked_at IS NULL AND 'cluster-connector'::agent_role = ANY(approved_roles);

-- +goose Down
DROP INDEX codename.agents_one_live_connector_per_target;
