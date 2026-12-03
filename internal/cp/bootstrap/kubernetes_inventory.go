package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type inventoryRows interface {
	RecordKubernetesInventory(context.Context, runtime.KubernetesInventory, []byte, []byte, func([]byte) bool) error
}

// ProcessKubernetesInventoryFrame verifies and stores recognized inventory reports.
func ProcessKubernetesInventoryFrame(ctx context.Context, tx ports.TenantTx, frame []byte) (bool, error) {
	serial, payload, inventory := agentwire.ReadInventoryInboxFrame(frame)
	if !inventory {
		return false, nil
	}
	if len(serial) == 0 {
		if rejection, ok := agentwire.ReadInventoryRejectionFrame(frame); ok {
			return true, rejection
		}
		return true, nil
	}
	rows, ok := tx.(inventoryRows)
	if !ok {
		return true, errcode.PLATFORM001
	}
	report := new(agentwire.Observation)
	if err := agentwire.Decode(payload, report); err != nil {
		return true, nil
	}
	agent, err := work.ParseID(report.GetReportProof().GetAgentId())
	if err != nil || agent == (work.ID{}) {
		return true, nil
	}
	snapshot, err := agentwire.ParseInventory(report, time.Now())
	if err != nil {
		reason := runtime.InventoryInvalidObservation
		if errors.Is(err, agentwire.ErrInventoryTime) {
			reason = runtime.InventoryObservationTime
		}
		return true, runtime.InventoryRejection{Agent: agent, Reason: reason}
	}
	err = rows.RecordKubernetesInventory(ctx, snapshot, serial, payload, func(chain []byte) bool {
		certificates, err := x509.ParseCertificates(chain)
		if err != nil || len(certificates) == 0 {
			return false
		}
		key, ok := certificates[0].PublicKey.(ed25519.PublicKey)
		return ok && agentwire.VerifyInventorySignature(report, key) == nil
	})
	if errors.Is(err, errcode.AGENT003) {
		err = runtime.InventoryRejection{Agent: snapshot.Agent, Reason: runtime.InventoryWorkerAuthority}
	}
	return true, err
}
