package postgres

import (
	"context"
	"encoding/json"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (s *IdentityStore) RecordSecretKeyDiagnostic(ctx context.Context, request work.ID, purpose ports.SecretPurpose, reason string) error {
	return s.inTx(ctx, pgx.TxOptions{}, func(rows *identityRows) error {
		return writeSecretKeyAudit(ctx, rows.q, s.installation, request, purpose, "secret.key-agreement", reason)
	})
}

func (store *Store) RecordRetiredSecretUse(ctx context.Context, transaction ports.TenantTx, purpose ports.SecretPurpose) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != store || store.role != API {
		return ErrTenantScope
	}
	installation := tx.session.scope.Ref().InstallationID
	return writeSecretKeyAudit(ctx, tx.queries, installation, work.ID(tx.session.TraceID()), purpose, "secret.sealed-with-retired-key", "retired")
}

func writeSecretKeyAudit(ctx context.Context, q *sqlgen.Queries, installation, request work.ID, purpose ports.SecretPurpose, action, reason string) error {
	decision := "denied"
	switch reason {
	case "active":
		decision = "allowed"
	case "retired":
		decision = "warning"
	}
	fields, _ := json.Marshal(map[string]string{"purpose": string(purpose), "reason": reason})
	return databaseError("could not append secret key audit", q.WriteInstallationAudit(ctx, sqlgen.WriteInstallationAuditParams{
		InstallationID: postgresID(installation), RequestID: postgresID(request), Action: action, Decision: decision, SafeFields: fields,
	}))
}
