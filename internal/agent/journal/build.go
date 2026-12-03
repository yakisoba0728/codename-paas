package journal

import (
	"bytes"
	"context"
	"database/sql"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/workcodec"
)

// RecoverInterruptedBuilds closes accepted builder effects only after their
// containers and network state have been removed by startup recovery.
func (j *Journal) RecoverInterruptedBuilds(ctx context.Context, trust, enrollment uint64, keyID string) error {
	return j.transaction(ctx, func(tx *sql.Tx) error {
		builds, err := interruptedBuilds(ctx, tx, trust, enrollment)
		if err != nil {
			return err
		}
		for _, build := range builds {
			build.ReceiptPhase, build.Code = workcodec.Completed, string(errcode.RUN002)
			if err := updateResult(ctx, tx, build, keyID); err != nil {
				return err
			}
		}
		return nil
	})
}

func interruptedBuilds(ctx context.Context, tx *sql.Tx, trust, enrollment uint64) ([]*workcodec.Receipt, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.body, e.body FROM effect f
		JOIN receipt r ON r.counter = f.receipt JOIN envelope_evidence e ON e.resource = f.resource_id
		WHERE e.trust = ? AND e.enrollment = ? ORDER BY r.counter`, trust, enrollment)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var builds []*workcodec.Receipt
	for rows.Next() {
		var body, signed []byte
		if err := rows.Scan(&body, &signed); err != nil {
			return nil, err
		}
		build, err := interruptedBuild(body, signed, trust, enrollment)
		if err != nil {
			return nil, err
		}
		if build != nil {
			builds = append(builds, build)
		}
	}
	return builds, rows.Err()
}

func interruptedBuild(body, signed []byte, trust, enrollment uint64) (*workcodec.Receipt, error) {
	receipt := new(workcodec.Receipt)
	if err := workcodec.Decode(body, receipt); err != nil {
		return nil, err
	}
	if receipt.ReceiptPhase != workcodec.Accepted || receipt.TrustGeneration != trust || receipt.EnrollmentGeneration != enrollment {
		return nil, nil
	}
	header := new(workcodec.SignedEnvelope)
	if err := workcodec.Decode(signed, header); err != nil {
		return nil, err
	}
	if !workcodec.IsRunBuild(header) || header.OperationId != receipt.OperationId ||
		header.Step != receipt.Step || !bytes.Equal(header.WorkDigest, receipt.WorkDigest) {
		return nil, nil
	}
	receipt.ObservedGeneration = receipt.ResourceGeneration
	receipt.ResourceIds = []string{header.ResourceId}
	return receipt, nil
}
