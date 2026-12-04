package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (s *IdentityStore) ReadOperation(ctx context.Context, principal ports.Principal, grant model.ScopeRef, application, operation work.ID) (ports.Operation, OperationDetail, error) {
	if operation == (work.ID{}) || !principal.Valid() {
		return ports.Operation{}, OperationDetail{}, errcode.RES001
	}
	var result ports.Operation
	var detail OperationDetail
	err := s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(rows *identityRows) error {
		q := rows.q
		operationID := postgresID(operation)
		org, err := rows.bindOperationOrganization(ctx, principal, grant, operationID)
		if err != nil {
			return err
		}
		row, err := q.ReadOperationDetail(ctx, sqlgen.ReadOperationDetailParams{OrgID: org, ID: operationID})
		if err != nil {
			return unknownOperation(err)
		}
		ports.ObserveAuditOrganization(ctx, org.Bytes)
		scope := rows.credentialScope(org, row.ProjectID, row.EnvironmentID)
		if principal.Kind() != model.SubjectHuman && (!policy.Contains(grant, scope) ||
			(application != (work.ID{}) && row.ApplicationID.Bytes != application)) {
			return errcode.RES001
		}
		result = ports.Operation{ID: model.OperationID(row.ID.Bytes), Scope: scope, PlanID: model.PlanID(row.PlanID.Bytes),
			Action: model.Action(row.Action), Generation: 1, Status: model.PhaseChange{
				Phase: model.OperationPhase(row.Phase), Reason: model.OperationReason(row.Reason), Detail: row.ReasonDetail,
			}}
		if row.HistoryRegressed && activeOperation(result.Status.Phase) {
			result.Status = model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonCPHistoryRegressed}
		}
		detail = OperationDetail{Subject: presentedSupplySubject(model.Action(row.Action), row.SubjectID.Bytes, scope.OrganizationID), Application: row.ApplicationID.Bytes, SubjectKind: row.SubjectKind, CreatedAt: row.CreatedAt.Time,
			UpdatedAt: clock.Latest(row.CreatedAt.Time, row.FinishedAt.Time), Release: row.ReleaseID.Bytes, FailureClass: row.FailureClass.String, FailureCode: errcode.Code(row.FailureCode)}
		return nil
	})
	return result, detail, err
}

func activeOperation(phase model.OperationPhase) bool {
	return phase.AllowsNewEffect() || phase == model.OperationHeld || phase == model.OperationCancelling
}

func (rows *identityRows) bindOperationOrganization(ctx context.Context, principal ports.Principal, grant model.ScopeRef,
	operation pgtype.UUID) (pgtype.UUID, error) {
	q := rows.q
	org := postgresID(grant.OrganizationID)
	if principal.Kind() == model.SubjectHuman {
		if err := q.BindObjectIndex(ctx, operation); err != nil {
			return org, lookupError(err)
		}
		var err error
		org, err = q.ResolveOperationOrganization(ctx, operation)
		if err != nil {
			return org, unknownOperation(err)
		}
	}
	if !org.Valid {
		return org, errcode.RES001
	}
	if err := q.BindIdentityOrganization(ctx, org); err != nil {
		return org, lookupError(err)
	}
	if principal.Kind() == model.SubjectHuman {
		_, err := q.AuthorizedOrganization(ctx, sqlgen.AuthorizedOrganizationParams{
			InstallationID: postgresID(rows.owner.installation), ID: org, UserID: postgresID(work.ID(principal.ID())),
		})
		if err != nil {
			return org, unknownOperation(err)
		}
	}
	return org, nil
}

type OperationDetail struct {
	Subject, Release, Application work.ID
	SubjectKind, FailureClass     string
	FailureCode                   errcode.Code
	CreatedAt, UpdatedAt          time.Time
}

func unknownOperation(err error) error {
	return requiredLookupError(err)
}
