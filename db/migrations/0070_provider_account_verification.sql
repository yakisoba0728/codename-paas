-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

ALTER TABLE provider_accounts
    ADD COLUMN scope_checked_at timestamptz,
    ADD COLUMN scope_check_outcome text CHECK (scope_check_outcome IN ('verified','rejected','unknown'));

CREATE TABLE provider_account_work (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    account_id uuid NOT NULL,
    account_generation generation_no NOT NULL,
    credential_version_id uuid NOT NULL,
    outcome text CHECK (outcome IN ('verified','rejected','unknown')),
    PRIMARY KEY (org_id,operation_id),
    FOREIGN KEY (org_id,operation_id) REFERENCES operations (org_id,id),
    FOREIGN KEY (org_id,account_id) REFERENCES provider_accounts (org_id,id)
);
ALTER TABLE provider_account_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE provider_account_work FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON provider_account_work TO codename_api,codename_worker
    USING (org_id=codename.tenant_org()) WITH CHECK (org_id=codename.tenant_org());
GRANT SELECT, INSERT, UPDATE (outcome) ON provider_account_work TO codename_api;
GRANT SELECT ON provider_account_work TO codename_worker,codename_backup;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TABLE provider_account_work;
ALTER TABLE provider_accounts DROP COLUMN scope_check_outcome, DROP COLUMN scope_checked_at;
