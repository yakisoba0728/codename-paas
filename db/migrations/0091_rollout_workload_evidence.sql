-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

CREATE TABLE rollout_workload_evidence (
    org_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    step_no integer NOT NULL,
    target_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    session_id uuid NOT NULL,
    report_sequence generation_no NOT NULL,
    observed_at timestamptz NOT NULL,
    work_digest sha256_digest NOT NULL,
    report_digest sha256_digest NOT NULL,
    restart_ordinal seq_no NOT NULL,
    PRIMARY KEY (org_id, operation_id, step_no, target_id),
    FOREIGN KEY (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        REFERENCES operation_steps (org_id, operation_id, step_no, work_digest, target_id, agent_id)
        ON DELETE CASCADE
);

ALTER TABLE rollout_workload_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE rollout_workload_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON rollout_workload_evidence TO codename_worker
    USING (org_id = tenant_org()) WITH CHECK (org_id = tenant_org());
GRANT SELECT, INSERT ON rollout_workload_evidence TO codename_worker;
GRANT UPDATE (session_id, report_sequence, observed_at, report_digest) ON rollout_workload_evidence TO codename_worker;
GRANT SELECT ON rollout_workload_evidence TO codename_backup;

-- +goose Down
DROP TABLE codename.rollout_workload_evidence;
