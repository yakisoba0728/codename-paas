package journal

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func (j *Journal) AppliedResources(ctx context.Context) ([]work.ResourceRef, error) {
	rows, err := j.db.QueryContext(ctx, `
SELECT a.id, a.generation, r.body FROM applied_resource a
JOIN effect e ON e.operation = a.operation AND e.step = a.step
JOIN receipt r ON r.counter = e.receipt
ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var resources []work.ResourceRef
	for rows.Next() {
		var id string
		var body []byte
		var ref work.ResourceRef
		if err := rows.Scan(&id, &ref.Generation, &body); err != nil {
			return nil, err
		}
		resource, err := work.ParseID(id)
		if err != nil {
			return nil, err
		}
		receipt := new(workcodec.Receipt)
		if err := workcodec.Decode(body, receipt); err != nil {
			return nil, err
		}
		ref.ID, ref.Fence = resource, work.ResourceFence(receipt.ResourceFence)
		resources = append(resources, ref)
	}
	return resources, errors.Join(rows.Err(), rows.Close())
}
