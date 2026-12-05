-- +goose Up
SET LOCAL search_path = codename, pg_catalog;

-- 0156 · D-055 미수락 입증의 저널 일치 기록
ALTER TABLE agent_progress_checkpoints
    ADD COLUMN journal_proven_counter seq_no,
    ADD COLUMN journal_proven_at timestamptz,
    ADD CONSTRAINT agent_journal_proof CHECK (
        num_nonnulls(journal_proven_counter, journal_proven_at) IN (0, 2)
        AND journal_proven_counter <= counter
    );
GRANT SELECT (journal_proven_counter, journal_proven_at) ON agent_progress_checkpoints TO codename_api;
GRANT SELECT (attempt, expires_at, trust_generation, enrollment_generation) ON step_signing_intents TO codename_api;
GRANT SELECT (org_id, operation_id, step_no, sequence_no, phase) ON work_receipts TO codename_api;

-- +goose Down
SET LOCAL search_path = codename, pg_catalog;

REVOKE SELECT (org_id, operation_id, step_no, sequence_no, phase) ON work_receipts FROM codename_api;
REVOKE SELECT (attempt, expires_at, trust_generation, enrollment_generation) ON step_signing_intents FROM codename_api;
ALTER TABLE agent_progress_checkpoints
    DROP CONSTRAINT agent_journal_proof,
    DROP COLUMN journal_proven_at,
    DROP COLUMN journal_proven_counter;
