-- +goose Up
GRANT SELECT (sanitized_diff, base_generation) ON codename.change_plans TO codename_signer;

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
DROP TABLE codename.builder_terminal_receipts;
REVOKE SELECT (sanitized_diff, base_generation) ON codename.change_plans FROM codename_signer;
