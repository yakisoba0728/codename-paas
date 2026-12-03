-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
CREATE TABLE tailnet_join_admissions (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    server_id uuid NOT NULL,
    actor_id uuid NOT NULL,
    admission_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,server_id) REFERENCES servers (org_id,id)
);
ALTER TABLE tailnet_join_admissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tailnet_join_admissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON tailnet_join_admissions TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON tailnet_join_admissions TO codename_api;
GRANT SELECT ON tailnet_join_admissions TO codename_worker,codename_backup;
GRANT SELECT (org_id,operation_id,server_id,account_id,expires_at,claimed_at) ON tailnet_join_material TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (org_id,operation_id,server_id,account_id,expires_at,claimed_at) ON tailnet_join_material FROM codename_api;
DROP TABLE tailnet_join_admissions;
