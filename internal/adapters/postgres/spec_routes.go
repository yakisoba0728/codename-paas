package postgres

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func reviewSpecRoute(ctx context.Context, db *tenantTx, doc plans.SpecificationDocument,
	current ports.DeclarationRecord) (work.ID, routeChangeInput, routePlanState, error) {
	input := routeChangeInput{Name: doc.Name, BaseGeneration: current.Generation}
	if json.Unmarshal(doc.Spec, &input.Spec) != nil {
		return work.ID{}, input, routePlanState{}, errcode.REQ006
	}
	target := current.ID
	if target == (work.ID{}) {
		if input.Spec.DNS.Mode == "manual" {
			// A manual host must use the dedicated plan that presents and binds its TXT proof.
			return target, input, routePlanState{}, errcode.ROUTE002
		}
		target = newRouteIdentity(db.session.scope.Ref(), input.Name)
	}
	state, err := reviewRouteSet(ctx, db, target, input, false)
	if err == nil && state.subject.PendingOperationID.Valid {
		err = errcode.RES002
	}
	return target, input, state, err
}

func (s EdgeConfiguration) writeSpecRoute(ctx context.Context, db *tenantTx, plan model.PlanID, step int32, change specChange) error {
	target, input, state, err := reviewSpecRoute(ctx, db, change.document, change.current)
	if err != nil {
		return err
	}
	base := state.subject.Generation
	expected := base
	if base == 0 {
		if err := s.createApprovedRoute(ctx, db, target, input, state); err != nil {
			return err
		}
		expected = 1
	}
	if err := configurationWrite(db.queries.BindSpecRouteWork(ctx, sqlgen.BindSpecRouteWorkParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan)), RouteID: postgresID(target), StepNo: step,
		BaseGeneration: expected, RouteGeneration: base + 1,
	})); err != nil {
		return err
	}
	if base == 0 {
		return nil
	}
	return stageRouteSet(ctx, db, plan, target, base, input, state)
}
