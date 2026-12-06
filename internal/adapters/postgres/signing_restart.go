package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type RestartReceipt struct {
	Input, SigningBytes, Signature []byte
}

const priorReceiptLimit = 32

// PriorRestartReceipt returns the latest completed revision receipt whose input matches the
// requested placement and revision. Other placements and revisions can share the resource fence.
func (tx *SigningStepTx) PriorRestartReceipt(ctx context.Context, step ManagedStepEvidence, accepts func(input []byte) bool) (RestartReceipt, error) {
	const failure = "could not read the preceding restart receipt"
	rows, err := tx.priorReceiptRows(ctx, step, []string{"EnsureRevision"}, nil)
	if err != nil {
		return RestartReceipt{}, databaseError(failure, err)
	}
	defer rows.Close()
	for rows.Next() {
		result, err := pgx.RowToStructByPos[RestartReceipt](rows)
		if err != nil {
			return RestartReceipt{}, databaseError(failure, err)
		}
		if accepts(result.Input) {
			return result, nil
		}
	}
	if err := rows.Err(); err != nil {
		return RestartReceipt{}, databaseError(failure, err)
	}
	return RestartReceipt{}, ErrNotFound
}

// PriorReceipts returns completed revision work on the step's resource below its fence, newest first.
func (tx *SigningStepTx) PriorReceipts(ctx context.Context, step ManagedStepEvidence) ([]RestartReceipt, error) {
	const failure = "could not read the preceding receipts"
	limit := priorReceiptLimit
	rows, err := tx.priorReceiptRows(ctx, step, []string{"EnsureRevision", "RetireRevision"}, &limit)
	if err != nil {
		return nil, databaseError(failure, err)
	}
	receipts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RestartReceipt])
	return receipts, databaseError(failure, err)
}

func (tx *SigningStepTx) priorReceiptRows(ctx context.Context, step ManagedStepEvidence, actions []string, limit *int) (pgx.Rows, error) {
	return tx.tx.Query(ctx, `
SELECT prior.canonical_input, receipt.report_signing_bytes, receipt.report_signature
FROM step_signing_intents AS prior
JOIN signed_envelopes USING (org_id, operation_id, step_no, sequence_no)
JOIN work_receipts AS receipt USING (org_id, operation_id, step_no, sequence_no)
WHERE prior.org_id = $1 AND prior.target_id = $2 AND prior.resource_id = $3
  AND prior.agent_id = $4 AND prior.trust_generation = $5 AND prior.enrollment_generation = $6
  AND prior.authorized_action = ANY($8::text[]) AND prior.role = 'workload'
  AND prior.resource_fence < $7 AND receipt.phase = 'Completed'
ORDER BY prior.resource_fence DESC
LIMIT $9`, postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Resource),
		postgresID(step.Agent), signedStepGeneration(uint64(tx.key.TrustGeneration)),
		signedStepGeneration(step.Enrollment), signedStepGeneration(step.Fence), actions, limit)
}

// InstanceRecord is workload work the signer signed on a slot, with the
// node's terminal report when one is stored: a completion with or without a
// failure code, or else a rejection. Unaccepted is true when the node's
// journal proved after the intent expired that no report exists for it.
type InstanceRecord struct {
	Operation, Agent  work.ID
	Step              work.StepNumber
	Retire            bool
	Unaccepted        bool
	Fence             uint64
	Trust, Enrollment uint64
	Receipt           RestartReceipt
}

// InstanceHistory returns every revision start and retirement the signer
// signed on the step's slot below its fence, oldest first. It is not limited
// by trust or enrollment generation, agent or count, so an instance started
// long ago or under an earlier enrollment is still seen.
func (tx *SigningStepTx) InstanceHistory(ctx context.Context, step ManagedStepEvidence) ([]InstanceRecord, error) {
	const failure = "could not read the slot's instance history"
	rows, err := tx.tx.Query(ctx, `
SELECT i.operation_id,i.agent_id,i.step_no,i.authorized_action='RetireRevision',`+provedUnacceptedIntent+`,
       i.resource_fence::bigint,i.trust_generation::bigint,i.enrollment_generation::bigint,i.canonical_input,
       coalesce(done.report_signing_bytes,''::bytea),coalesce(done.report_signature,''::bytea)
FROM step_signing_intents i
JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
LEFT JOIN LATERAL (
    SELECT r.report_signing_bytes,r.report_signature FROM work_receipts r
    WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
      AND r.phase IN ('Completed','Rejected')
    ORDER BY (r.phase='Completed') DESC LIMIT 1
) done ON true
WHERE (i.org_id,i.target_id,i.resource_id)=($1,$2,$3) AND i.role='workload'
  AND i.authorized_action IN ('EnsureRevision','RetireRevision') AND i.resource_fence<$4
ORDER BY i.resource_fence,i.operation_id,i.step_no,i.sequence_no`, postgresID(tx.key.OrganizationID), postgresID(step.Target),
		postgresID(step.Resource), signedStepGeneration(step.Fence))
	if err != nil {
		return nil, databaseError(failure, err)
	}
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (InstanceRecord, error) {
		var record InstanceRecord
		var operation, agent pgtype.UUID
		var step int32
		var fence, trust, enrollment int64
		err := row.Scan(&operation, &agent, &step, &record.Retire, &record.Unaccepted, &fence, &trust, &enrollment,
			&record.Receipt.Input, &record.Receipt.SigningBytes, &record.Receipt.Signature)
		record.Operation, record.Agent, record.Step = operation.Bytes, agent.Bytes, work.StepNumber(unsignedStepNumber(step))
		record.Fence, record.Trust, record.Enrollment = unsignedCounter(fence), unsignedCounter(trust), unsignedCounter(enrollment)
		return record, err
	})
	return records, databaseError(failure, err)
}
