-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
CREATE TABLE approved_restart_steps (
    org_id uuid NOT NULL,
    plan_id uuid NOT NULL,
    plan_digest sha256_digest NOT NULL,
    step_no integer NOT NULL CHECK (step_no BETWEEN 0 AND 499),
    placement_id uuid NOT NULL,
    target_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    previous_ordinal seq_no NOT NULL,
    issued_ordinal generation_no NOT NULL CHECK (issued_ordinal > previous_ordinal),
    interrupts boolean NOT NULL,
    PRIMARY KEY (org_id, plan_id, step_no),
    FOREIGN KEY (org_id, plan_id, plan_digest) REFERENCES change_plans (org_id, id, plan_digest) ON DELETE CASCADE
);
ALTER TABLE approved_restart_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE approved_restart_steps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON approved_restart_steps TO codename_api, codename_signer
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT INSERT ON approved_restart_steps TO codename_api;
GRANT SELECT ON approved_restart_steps TO codename_signer, codename_backup;

-- +goose Down
DROP TABLE codename.approved_restart_steps;
