package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type rolloutWorkloadEvidenceRows interface {
	RecordRolloutWorkloadEvidence(context.Context, runtime.WorkloadEvidence, string, []byte, func([32]byte) ([]byte, error)) error
}

// ProcessRuntimeReportFrame is the worker inbox handler for node reports that are not work receipts.
func ProcessRuntimeReportFrame(ctx context.Context, tx ports.TenantTx, frame []byte) (bool, error) {
	if payload, ok := agentwire.ReadWorkloadEvidenceFrame(frame); ok {
		return true, recordWorkloadEvidenceFrame(ctx, tx, payload)
	}
	if payload, ok := agentwire.ReadResourceObservationFrame(frame); ok {
		return true, recordResourceObservationFrame(ctx, tx, payload)
	}
	return ProcessKubernetesInventoryFrame(ctx, tx, frame)
}

func recordWorkloadEvidenceFrame(ctx context.Context, tx ports.TenantTx, payload []byte) error {
	report := new(agentwire.Observation)
	if agentwire.Decode(payload, report) != nil {
		return errcode.AGENT003
	}
	proof, err := agentwire.ParseWorkloadEvidence(report, time.Now())
	challenge := work.SessionChallenge(proof.Session)
	if err != nil || !bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) {
		return errcode.AGENT003
	}
	return recordVerifiedWorkloadEvidence(ctx, tx, report, proof)
}

func recordVerifiedWorkloadEvidence(ctx context.Context, tx ports.TenantTx, report *agentwire.Observation, proof runtime.WorkloadEvidence) error {
	rows, ok := tx.(rolloutWorkloadEvidenceRows)
	if !ok {
		return errcode.PLATFORM001
	}
	signature := report.GetReportProof().GetSignature()
	return rows.RecordRolloutWorkloadEvidence(ctx, proof, report.GetReportProof().GetKeyId(), signature, func(public [32]byte) ([]byte, error) {
		signed, err := agentwire.VerifiedReportInput(report, ed25519.PublicKey(public[:]))
		if err != nil {
			return nil, errcode.AGENT003
		}
		return signed, nil
	})
}
