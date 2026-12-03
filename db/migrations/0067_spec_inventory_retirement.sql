-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE placements ADD COLUMN archived_at timestamptz;
ALTER TABLE services ADD COLUMN archived_at timestamptz;

GRANT DELETE ON service_volume_mounts TO codename_api;
CREATE POLICY spec_mount_remove ON service_volume_mounts AS RESTRICTIVE FOR DELETE TO codename_api
USING (EXISTS (
    SELECT FROM operations o JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    WHERE (o.org_id,o.project_id,o.environment_id)=(service_volume_mounts.org_id,service_volume_mounts.project_id,service_volume_mounts.environment_id)
      AND o.id::text=current_setting('app.spec_operation',true)
      AND o.actor_id=codename.tenant_subject() AND o.action IN ('planSpecApply','planImportBundle') AND p.phase='Applied'
));

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP POLICY spec_mount_remove ON service_volume_mounts;
REVOKE DELETE ON service_volume_mounts FROM codename_api;
ALTER TABLE services DROP COLUMN archived_at;
ALTER TABLE placements DROP COLUMN archived_at;
