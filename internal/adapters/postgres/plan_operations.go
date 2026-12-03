package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

func (tx *tenantTx) Get(ctx context.Context, id ports.OperationID) (ports.Operation, error) {
	if tx.store == nil || tx.store.role != API {
		return ports.Operation{}, ErrRowsUnavailable
	}
	row, err := tx.queries.ReadAcceptedOperation(ctx, sqlgen.ReadAcceptedOperationParams{OrgID: tx.org(), ID: postgresID(work.ID(id))})
	scope := tx.scopeFor(row.ProjectID, row.EnvironmentID)
	if !row.ID.Valid || scope != tx.session.scope.Ref() {
		return ports.Operation{}, lookupError(err)
	}
	return ports.Operation{ID: model.OperationID(row.ID.Bytes), Scope: scope, PlanID: model.PlanID(row.PlanID.Bytes),
		Action: model.Action(row.Action), Status: model.PhaseChange{Phase: model.OperationPhase(row.Phase),
			Reason: model.OperationReason(row.Reason)}, Generation: 1}, nil
}

func (tx *tenantTx) InsertAuthorized(ctx context.Context, input ports.AuthorizedOperation) error {
	if tx.store == nil || tx.store.role != API {
		return ErrRowsUnavailable
	}
	op, authorization := input.Operation, input.Authorization
	if op.Scope != tx.session.scope.Ref() || op.Scope != authorization.Scope || op.Action != authorization.Action ||
		authorization.Subject != tx.session.scope.Subject() || op.Status.Phase != model.OperationQueued {
		return ErrTenantScope
	}
	row, err := tx.plan(ctx, op.PlanID)
	if err != nil {
		return err
	}
	if !row.ID.Valid || row.ActorID.Bytes != work.ID(authorization.Subject.ID()) || row.Action != string(op.Action) ||
		work.Generation(unsignedCounter(row.PBasePolicyGeneration)) != authorization.PolicyGeneration ||
		authorization.PlanDigest != digestValue(row.PPlanDigest) || tx.scopeFor(row.ProjectID, row.EnvironmentID) != op.Scope {
		return errcode.RES001
	}
	user, session, credential, err := tx.managedAuthority(ctx, authorization.Subject)
	if err != nil {
		return err
	}
	authority := session
	if credential.Valid {
		authority = credential
	}
	id := postgresID(work.ID(op.ID))
	kinds := [...]string{"", "installation", "organization", "project", "environment"}
	if err := requireWrite(tx.queries.InsertAcceptedOperation(ctx, sqlgen.InsertAcceptedOperationParams{
		ID: id, ScopeKind: kinds[tx.session.scope.Kind()], AuthorityRef: authority,
		OrgID: tx.org(), PlanID: row.ID, PlanDigest: authorization.PlanDigest[:],
	})); err != nil {
		return err
	}
	if err := requireWrite(tx.queries.InsertAcceptedAuthority(ctx, sqlgen.InsertAcceptedAuthorityParams{
		AuthorizedBy: user, PrincipalUserID: user, PrincipalSessionID: session, PrincipalTokenID: credential,
		OrgID: tx.org(), OperationID: id,
	})); err != nil {
		return err
	}
	if err := tx.queries.BindObjectIndex(ctx, id); err != nil {
		return lookupError(err)
	}
	return databaseError("could not index accepted operation", tx.queries.IndexOperation(ctx, sqlgen.IndexOperationParams{ID: id, OrgID: tx.org()}))
}

func (tx *tenantTx) managedAuthority(ctx context.Context, subject model.Subject) (user, session, token pgtype.UUID, err error) {
	switch subject.Kind() {
	case model.SubjectHuman:
		current := boundHumanSession(ctx)
		if current.Subject != subject.ID() || current.ID == (work.ID{}) {
			err = errcode.AUTH001
			return
		}
		user, session = postgresID(work.ID(subject.ID())), postgresID(current.ID)
	case model.SubjectAutomation:
		token = postgresID(work.ID(subject.ID()))
		row, loadErr := tx.queries.LockPlanToken(ctx, sqlgen.LockPlanTokenParams{OrgID: tx.org(), ID: token})
		user, err = row.IssuedBy, loadErr
	case model.SubjectSystem:
		err = errcode.AUTH002
	}
	return
}

func (*tenantTx) SetPhase(context.Context, ports.OperationID, ports.LeaseFence, ports.PhaseChange) error {
	return ErrRowsUnavailable
}
