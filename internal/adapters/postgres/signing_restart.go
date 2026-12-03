package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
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
