-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- A row kept only the digest of the latest report. A rollout in flight collects its window again from signed reports.
DELETE FROM rollout_workload_evidence;
ALTER TABLE rollout_workload_evidence
    DROP CONSTRAINT rollout_workload_evidence_pkey,
    ADD COLUMN report_signing_bytes bytea NOT NULL CHECK (octet_length(report_signing_bytes) BETWEEN 1 AND 8192),
    ADD COLUMN report_signature bytea NOT NULL CHECK (octet_length(report_signature) = 64),
    ADD CONSTRAINT rollout_workload_evidence_report_digest CHECK (report_digest = sha256(report_signing_bytes)),
    ADD PRIMARY KEY (org_id, operation_id, step_no, target_id, session_id, report_sequence);
CREATE INDEX rollout_workload_evidence_window
    ON rollout_workload_evidence (org_id, operation_id, step_no, target_id, observed_at DESC);
REVOKE UPDATE (session_id, report_sequence, observed_at, report_digest) ON rollout_workload_evidence FROM codename_worker;
ALTER POLICY tenant_scope ON rollout_workload_evidence TO codename_worker, codename_signer;
GRANT SELECT ON rollout_workload_evidence TO codename_signer;
-- The signer matches a placement to its approved rollout limits in the application spec by name.
GRANT SELECT (name) ON placements TO codename_signer;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;
REVOKE SELECT (name) ON placements FROM codename_signer;
REVOKE SELECT ON rollout_workload_evidence FROM codename_signer;
ALTER POLICY tenant_scope ON rollout_workload_evidence TO codename_worker;
DROP INDEX rollout_workload_evidence_window;
DELETE FROM rollout_workload_evidence;
ALTER TABLE rollout_workload_evidence
    DROP CONSTRAINT rollout_workload_evidence_pkey,
    DROP CONSTRAINT rollout_workload_evidence_report_digest,
    DROP COLUMN report_signing_bytes,
    DROP COLUMN report_signature,
    ADD PRIMARY KEY (org_id, operation_id, step_no, target_id);
GRANT UPDATE (session_id, report_sequence, observed_at, report_digest) ON rollout_workload_evidence TO codename_worker;
