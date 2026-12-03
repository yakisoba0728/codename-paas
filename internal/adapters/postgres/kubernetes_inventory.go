package postgres

import (
	"context"
	"encoding/json"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func (tx *tenantTx) RecordKubernetesInventory(ctx context.Context, snapshot runtime.KubernetesInventory, serial, signed []byte,
	verify func([]byte) bool) error {
	if tx.store.role != Worker || verify == nil || len(signed) == 0 || len(signed) >= 262144 || len(serial) == 0 || len(serial) > 20 {
		return runtime.InventoryRejection{Agent: snapshot.Agent, Reason: runtime.InventoryWorkerAuthority}
	}
	agent, target := postgresID(snapshot.Agent), postgresID(snapshot.Target)
	authority, err := tx.queries.VerifyKubernetesInventoryAuthority(ctx, sqlgen.VerifyKubernetesInventoryAuthorityParams{
		OrgID: tx.org(), AgentID: agent, TargetID: target, EnrollmentGeneration: snapshot.Enrollment, TrustGeneration: snapshot.Trust, CertificateSerial: serial,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return runtime.InventoryRejection{Agent: snapshot.Agent, Reason: runtime.InventoryWorkerAuthority}
	}
	if err != nil {
		return databaseError("could not verify inventory authority", err)
	}
	if authority.Rejection != "" {
		return runtime.InventoryRejection{Agent: snapshot.Agent, Reason: inventoryAuthorityReason(authority.Rejection)}
	}
	if !verify(authority.CertificateChainDer) {
		return runtime.InventoryRejection{Agent: snapshot.Agent, Reason: runtime.InventoryWorkerSignature}
	}
	nodes, err := json.Marshal(snapshot.Nodes)
	if err != nil {
		return runtime.InventoryRejection{Agent: snapshot.Agent, Reason: runtime.InventoryWorkerAuthority}
	}
	return databaseError("could not store Kubernetes inventory", tx.queries.SaveKubernetesInventory(ctx, sqlgen.SaveKubernetesInventoryParams{
		OrgID: tx.org(), AgentID: agent, TargetID: target, EnrollmentGeneration: snapshot.Enrollment, TrustGeneration: snapshot.Trust, CertificateSerial: serial,
		Generation: snapshot.Generation, ObservedAt: timestamp(snapshot.ObservedAt), Nodes: nodes, SignedReport: signed,
	}))
}

func inventoryAuthorityReason(reason string) runtime.InventoryRejectionReason {
	switch reason {
	case runtime.InventoryWorkerTarget.String():
		return runtime.InventoryWorkerTarget
	case runtime.InventoryWorkerGeneration.String():
		return runtime.InventoryWorkerGeneration
	case runtime.InventoryWorkerCertificate.String():
		return runtime.InventoryWorkerCertificate
	default:
		return runtime.InventoryWorkerAuthority
	}
}
