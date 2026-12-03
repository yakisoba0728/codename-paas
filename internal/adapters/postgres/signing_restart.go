package postgres

import "context"

type RestartReceipt struct {
	Input, SigningBytes, Signature []byte
}

// PriorRestartReceipt returns the latest completed revision receipt on the step's target and
// resource whose signed input the caller accepts. Other placements and revisions share that fence.
func (tx *SigningStepTx) PriorRestartReceipt(ctx context.Context, step ManagedStepEvidence, accepts func(input []byte) bool) (RestartReceipt, error) {
	const failure = "could not read the preceding restart receipt"
	rows, err := tx.tx.Query(ctx, `
SELECT prior.canonical_input, receipt.report_signing_bytes, receipt.report_signature
FROM step_signing_intents AS prior
JOIN work_receipts AS receipt USING (org_id, operation_id, step_no, sequence_no)
WHERE prior.org_id = $1 AND prior.target_id = $2 AND prior.resource_id = $3
  AND prior.agent_id = $4 AND prior.trust_generation = $5 AND prior.enrollment_generation = $6
  AND prior.authorized_action = 'EnsureRevision' AND prior.role = 'workload'
  AND prior.resource_fence < $7 AND receipt.phase = 'Completed'
ORDER BY prior.resource_fence DESC`, postgresID(tx.key.OrganizationID), postgresID(step.Target), postgresID(step.Resource),
		postgresID(step.Agent), signedStepGeneration(uint64(tx.key.TrustGeneration)),
		signedStepGeneration(step.Enrollment), signedStepGeneration(step.Fence))
	if err != nil {
		return RestartReceipt{}, databaseError(failure, err)
	}
	defer rows.Close()
	for rows.Next() {
		var result RestartReceipt
		if err := rows.Scan(&result.Input, &result.SigningBytes, &result.Signature); err != nil {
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
