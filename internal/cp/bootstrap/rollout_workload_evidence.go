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

func processRuntimeReportFrame(ctx context.Context, tx ports.TenantTx, frame []byte) (bool, error) {
	payload, ok := agentwire.ReadWorkloadEvidenceFrame(frame)
	if !ok {
		return ProcessKubernetesInventoryFrame(ctx, tx, frame)
	}
	report := new(agentwire.Observation)
	if agentwire.Decode(payload, report) != nil {
		return true, errcode.AGENT003
	}
	proof, err := agentwire.ParseWorkloadEvidence(report, time.Now())
	challenge := work.SessionChallenge(proof.Session)
	if err != nil || !bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) {
		return true, errcode.AGENT003
	}
	rows, ok := tx.(rolloutWorkloadEvidenceRows)
	if !ok {
		return true, errcode.PLATFORM001
	}
	signature := report.GetReportProof().GetSignature()
	return true, rows.RecordRolloutWorkloadEvidence(ctx, proof, report.GetReportProof().GetKeyId(), signature, func(public [32]byte) ([]byte, error) {
		signed, err := agentwire.VerifyWorkloadEvidence(report, ed25519.PublicKey(public[:]))
		if err != nil {
			return nil, errcode.AGENT003
		}
		return signed, nil
	})
}
