package postgres

import (
	"context"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (s *IdentityStore) CountAIRequest(ctx context.Context, scope model.TenantScope, action model.Action, purpose string, limit int32) error {
	var limited bool
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows := tx.(*tenantTx)
		principal := postgresID(work.ID(scope.Subject().ID()))
		count, err := rows.queries.CountAIRequest(ctx, sqlgen.CountAIRequestParams{
			OrgID: rows.org(), PrincipalID: principal, Purpose: purpose, RequestLimit: limit,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			limited = true
			return s.AppendInTx(ctx, tx, ports.AuditRecord{
				Action: action, Code: string(errcode.AI003), RequestID: tx.Session().TraceID(), SubjectID: scope.Subject().ID(),
			})
		}
		if err != nil {
			return lookupError(err)
		}
		if count == 1 {
			return lookupError(rows.queries.PruneAIRequestBuckets(ctx, sqlgen.PruneAIRequestBucketsParams{
				OrgID: rows.org(), PrincipalID: principal, Purpose: purpose,
			}))
		}
		return nil
	})
	if err == nil && limited {
		return errcode.AI003
	}
	return err
}
