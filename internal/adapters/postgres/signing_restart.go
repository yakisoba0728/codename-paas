package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type RestartReceipt struct {
	Input, SigningBytes, Signature []byte
}

const priorReceiptLimit = 32

func (tx *SigningStepTx) PriorRestartReceipt(ctx context.Context, step ManagedStepEvidence) (RestartReceipt, error) {
	receipts, err := tx.priorReceipts(ctx, step, []string{"EnsureRevision"}, 1)
	if err != nil {
		return RestartReceipt{}, err
	}
	if len(receipts) == 0 {
		return RestartReceipt{}, ErrNotFound
	}
	return receipts[0], nil
}

// PriorReceipts returns the completed revision work on the step's resource below its fence, newest first.
func (tx *SigningStepTx) PriorReceipts(ctx context.Context, step ManagedStepEvidence) ([]RestartReceipt, error) {
	return tx.priorReceipts(ctx, step, []string{"EnsureRevision", "RetireRevision"}, priorReceiptLimit)
}

func (tx *SigningStepTx) priorReceipts(ctx context.Context, step ManagedStepEvidence, actions []string, limit int) ([]RestartReceipt, error) {
	rows, err := tx.tx.Query(ctx, `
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
	if err != nil {
		return nil, databaseError("could not read the preceding receipts", err)
	}
	receipts, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RestartReceipt, error) {
		var receipt RestartReceipt
		err := row.Scan(&receipt.Input, &receipt.SigningBytes, &receipt.Signature)
		return receipt, err
	})
	return receipts, databaseError("could not read the preceding receipts", err)
}
