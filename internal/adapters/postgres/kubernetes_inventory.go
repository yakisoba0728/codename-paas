package postgres

import (
	"context"
	"encoding/json"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

func (tx *tenantTx) RecordKubernetesInventory(ctx context.Context, snapshot runtime.KubernetesInventory, serial, signed []byte,
	verify func([]byte) bool) error {
	if tx.store.role != Worker || verify == nil || len(signed) == 0 || len(signed) >= 262144 || len(serial) == 0 || len(serial) > 20 {
		return errcode.AGENT003
	}
	agent, target := postgresID(snapshot.Agent), postgresID(snapshot.Target)
	certificate, err := tx.queries.VerifyKubernetesInventoryAuthority(ctx, sqlgen.VerifyKubernetesInventoryAuthorityParams{
		OrgID: tx.org(), AgentID: agent, TargetID: target, EnrollmentGeneration: snapshot.Enrollment, TrustGeneration: snapshot.Trust, CertificateSerial: serial,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.AGENT003
	}
	if err != nil {
		return databaseError("could not verify inventory authority", err)
	}
	if !verify(certificate) {
		return errcode.AGENT003
	}
	nodes, err := json.Marshal(snapshot.Nodes)
	if err != nil {
		return errcode.AGENT003
	}
	return databaseError("could not store Kubernetes inventory", tx.queries.SaveKubernetesInventory(ctx, sqlgen.SaveKubernetesInventoryParams{
		OrgID: tx.org(), AgentID: agent, TargetID: target, EnrollmentGeneration: snapshot.Enrollment, TrustGeneration: snapshot.Trust, CertificateSerial: serial,
		Generation: snapshot.Generation, ObservedAt: timestamp(snapshot.ObservedAt), Nodes: nodes, SignedReport: signed,
	}))
}
