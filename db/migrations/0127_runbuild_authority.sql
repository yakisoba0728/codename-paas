-- +goose Up
SET LOCAL search_path = codename, pg_catalog;
ALTER TABLE change_plans ADD COLUMN runbuild_source jsonb
    CHECK (runbuild_source IS NULL OR (action = 'planAppDeploy' AND jsonb_typeof(runbuild_source) = 'object'));
GRANT SELECT (runbuild_source, base_generation) ON codename.change_plans TO codename_signer;

CREATE TABLE codename.builder_terminal_receipts (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    sequence_no codename.generation_no NOT NULL,
    phase text NOT NULL CHECK (phase IN ('Completed', 'Rejected')),
    verified_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (org_id, operation_id, step_no, sequence_no),
    FOREIGN KEY (org_id, operation_id, step_no, sequence_no, phase)
        REFERENCES codename.work_receipts (org_id, operation_id, step_no, sequence_no, phase)
);
ALTER TABLE codename.builder_terminal_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE codename.builder_terminal_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON codename.builder_terminal_receipts
  USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT ON codename.builder_terminal_receipts TO codename_worker, codename_signer;
GRANT INSERT (org_id, operation_id, step_no, sequence_no, phase)
    ON codename.builder_terminal_receipts TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
DROP TABLE codename.builder_terminal_receipts;
REVOKE SELECT (base_generation) ON codename.change_plans FROM codename_signer;
ALTER TABLE change_plans DROP COLUMN runbuild_source;
