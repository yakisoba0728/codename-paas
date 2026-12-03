-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE tunnels ADD UNIQUE (org_id, name);
GRANT INSERT (name), UPDATE (updated_at) ON tunnels TO codename_api;

CREATE TABLE provider_tunnel_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    tunnel_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_generation generation_no NOT NULL,
    tunnel_generation generation_no NOT NULL,
    compromised boolean NOT NULL DEFAULT false,
    connections_retired boolean NOT NULL DEFAULT false,
    previous_version_id uuid,
    material jsonb CHECK (material IS NULL OR jsonb_typeof(material)='object'),
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,account_id) REFERENCES provider_accounts (org_id,id)
);
ALTER TABLE provider_tunnel_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_tunnel_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON provider_tunnel_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT ON provider_tunnel_work TO codename_api;
GRANT SELECT ON provider_tunnel_work TO codename_worker,codename_backup;
GRANT UPDATE (connections_retired) ON provider_tunnel_work TO codename_worker;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TABLE provider_tunnel_work;
REVOKE INSERT (name), UPDATE (updated_at) ON tunnels FROM codename_api;
ALTER TABLE tunnels DROP CONSTRAINT tunnels_org_id_name_key;
