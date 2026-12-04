package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type resourceObservationRows interface {
	RecordResourceObservation(context.Context, runtime.ResourceReport, runtime.SignedResourceReport, func([32]byte) bool) error
}

// recordResourceObservationFrame keeps the signing input and node signature of a node
// report so the signer can verify the observed state without trusting this worker.
func recordResourceObservationFrame(ctx context.Context, tx ports.TenantTx, payload []byte) error {
	report := new(agentwire.Observation)
	if agentwire.Decode(payload, report) != nil {
		return errcode.AGENT003
	}
	seen, err := agentwire.ParseResourceObservation(report, time.Now())
	if errors.Is(err, agentwire.ErrReportTime) {
		return nil
	}
	challenge := work.SessionChallenge(seen.Session)
	if err != nil || !bytes.Equal(report.GetReportProof().GetSessionChallenge(), challenge[:]) {
		return errcode.AGENT003
	}
	signed, err := agentwire.SignedResourceObservation(report)
	if err != nil {
		return errcode.AGENT003
	}
	rows, ok := tx.(resourceObservationRows)
	if !ok {
		return errcode.PLATFORM001
	}
	if err := rows.RecordResourceObservation(ctx, seen, signed, func(public [32]byte) bool {
		return ed25519.Verify(public[:], signed.SigningBytes, signed.Signature)
	}); err != nil || !seen.DockerServing {
		return err
	}
	proof, err := agentwire.ParseWorkloadEvidence(report, time.Now())
	if err != nil {
		return nil
	}
	return recordVerifiedWorkloadEvidence(ctx, tx, report, proof)
}
