-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE cluster_bindings ADD COLUMN gateway_listener dns_label;
GRANT SELECT (gateway_listener) ON cluster_bindings TO codename_signer;

-- Restore a listener only when an applied plan approved this exact binding.
CREATE POLICY cluster_listener_migration_plans ON change_plans FOR SELECT TO codename_migrator USING (true);
CREATE POLICY cluster_listener_migration_bindings ON cluster_bindings TO codename_migrator USING (true) WITH CHECK (true);
WITH approved AS (
    SELECT b.org_id, b.cluster_id, b.environment_id, min(p.typed_input->>'gatewayListener') AS listener
    FROM cluster_bindings b JOIN change_plans p ON (p.org_id,p.subject_id)=(b.org_id,b.cluster_id)
    WHERE p.action='planClusterConnect' AND p.phase='Applied'
      AND p.typed_input->>'projectRef'=b.project_id::text
      AND p.typed_input->>'environmentRef'=b.environment_id::text
      AND p.typed_input->>'namespace'=b.namespace
      AND p.typed_input->>'gatewayName'=b.gateway_name
      AND p.typed_input->>'gatewayNamespace'=b.gateway_namespace
      AND p.typed_input->>'gatewayListener' ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
    GROUP BY b.org_id,b.cluster_id,b.environment_id
    HAVING count(DISTINCT p.typed_input->>'gatewayListener')=1
)
UPDATE cluster_bindings b SET gateway_listener=approved.listener
FROM approved WHERE (b.org_id,b.cluster_id,b.environment_id)=(approved.org_id,approved.cluster_id,approved.environment_id);

DROP POLICY cluster_listener_migration_bindings ON cluster_bindings;
DROP POLICY cluster_listener_migration_plans ON change_plans;

ALTER TABLE agent_progress_checkpoints
    ADD COLUMN cluster_binding_capability text,
    ADD COLUMN cluster_verification_sequence bigint NOT NULL DEFAULT 0 CHECK (cluster_verification_sequence >= 0),
    ADD COLUMN cluster_verified_at timestamptz;
GRANT SELECT (cluster_binding_capability, cluster_verified_at) ON agent_progress_checkpoints TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE agent_progress_checkpoints DROP COLUMN cluster_verified_at, DROP COLUMN cluster_binding_capability, DROP COLUMN cluster_verification_sequence;
ALTER TABLE cluster_bindings DROP COLUMN gateway_listener;
