package journal

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

// CandidateWork returns the settled work on each resource that has not been
// published as its applied revision. Kubernetes Prepare is such a work.
func (j *Journal) CandidateWork(ctx context.Context) ([]runtime.CandidateWork, error) {
	rows, err := j.db.QueryContext(ctx, `
SELECT resource.id, receipt.body
FROM resource
JOIN effect ON (effect.resource_id,effect.resource_fence,effect.digest)=(resource.id,resource.fence,resource.digest)
JOIN receipt ON receipt.counter=effect.receipt
WHERE NOT EXISTS (
    SELECT 1 FROM applied_resource a
    WHERE (a.id,a.operation,a.step,a.digest)=(resource.id,effect.operation,effect.step,effect.digest)
)
ORDER BY resource.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []runtime.CandidateWork
	for rows.Next() {
		var id string
		var body []byte
		if err := rows.Scan(&id, &body); err != nil {
			return nil, err
		}
		receipt := new(workcodec.Receipt)
		if err := workcodec.Decode(body, receipt); err != nil {
			return nil, err
		}
		if receipt.ReceiptPhase != workcodec.Completed || receipt.Code != "" || receipt.ObservedGeneration != receipt.ResourceGeneration {
			continue
		}
		res, resErr := work.ParseID(id)
		op, opErr := work.ParseID(receipt.OperationId)
		if resErr != nil || opErr != nil || len(receipt.WorkDigest) != len(work.Digest{}) {
			return nil, workcodec.ErrJournalDiverged
		}
		result = append(result, runtime.CandidateWork{
			Resource: work.ResourceRef{ID: res, Generation: work.Generation(receipt.ResourceGeneration), Fence: work.ResourceFence(receipt.ResourceFence)},
			Applied: runtime.AppliedResource{OperationID: op, Step: work.StepNumber(receipt.Step),
				Generation: work.Generation(receipt.ResourceGeneration), WorkDigest: work.Digest(receipt.WorkDigest)},
		})
	}
	return result, rows.Err()
}
