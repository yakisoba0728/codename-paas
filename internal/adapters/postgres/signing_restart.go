package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

type RestartReceipt struct {
	Input, SigningBytes, Signature []byte
}

func (tx *SigningStepTx) PriorRestartReceipt(ctx context.Context, step ManagedStepEvidence) (RestartReceipt, error) {
	var result RestartReceipt
	err := tx.tx.QueryRow(ctx, `
SELECT prior.canonical_input, receipt.report_signing_bytes, receipt.report_signature
FROM step_signing_intents AS prior
JOIN work_receipts AS receipt USING (org_id, operation_id, step_no, sequence_no)
WHERE prior.org_id = $1 AND prior.target_id = $2 AND prior.resource_id = $3
  AND prior.agent_id = $4 AND prior.trust_generation = $5 AND prior.enrollment_generation = $6
  AND prior.authorized_action = 'EnsureRevision' AND prior.role = 'workload'
  AND prior.resource_fence < $7 AND receipt.phase = 'Completed'
ORDER BY prior.resource_fence DESC
LIMIT 1`, postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Resource),
		postgresID(step.Agent), signedStepGeneration(uint64(tx.key.TrustGeneration)),
		signedStepGeneration(step.Enrollment), signedStepGeneration(step.Fence)).
		Scan(&result.Input, &result.SigningBytes, &result.Signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, ErrNotFound
	}
	return result, databaseError("could not read the preceding restart receipt", err)
}
