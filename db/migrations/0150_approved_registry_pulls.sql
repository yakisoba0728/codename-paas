-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE approved_registry_pulls (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    registry_id uuid NOT NULL,
    registry_generation generation_no NOT NULL,
    version_id uuid NOT NULL,
    PRIMARY KEY (org_id, operation_id),
    FOREIGN KEY (org_id, operation_id) REFERENCES operations (org_id, id),
    FOREIGN KEY (org_id, registry_id) REFERENCES registry_accounts (org_id, id),
    FOREIGN KEY (org_id, version_id) REFERENCES secret_versions (org_id, id)
);

ALTER TABLE approved_registry_pulls ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_registry_pulls FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_registry_pulls TO codename_api, codename_worker, codename_signer
    USING (org_id = codename.tenant_org()) WITH CHECK (org_id = codename.tenant_org());
GRANT SELECT ON approved_registry_pulls TO codename_api, codename_worker, codename_signer, codename_backup;
GRANT INSERT ON approved_registry_pulls TO codename_api;

-- +goose Down
DROP TABLE codename.approved_registry_pulls;
