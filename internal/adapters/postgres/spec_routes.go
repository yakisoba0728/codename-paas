package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// Lock existing rows in rollout approval order before staging numbered work.
func (db *tenantTx) lockExistingSpecRoutes(ctx context.Context, changes []specChange) error {
	var routes []pgtype.UUID
	for _, change := range changes {
		if change.change != "" && change.document.Kind == "Route" && change.current.ID != (work.ID{}) {
			routes = append(routes, postgresID(change.current.ID))
		}
	}
	if len(routes) == 0 {
		return nil
	}
	_, err := db.raw.Exec(ctx, `SELECT id FROM routes WHERE org_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE`,
		db.org(), routes)
	return databaseError("could not lock specification routes", err)
}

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
	base := change.current.Generation
	if base != state.subject.Generation {
		return errcode.PLAN003
	}
	expected := base
	if base == 0 {
		if err := createApprovedRoute(ctx, db, target, input, state); err != nil {
			return err
		}
		expected = 1
	} else if err := s.checkRouteSet(ctx, db, target, base, state.subject.ExposureMode != input.Spec.Exposure.Mode, false); err != nil {
		return err
	}
	if err := configurationWrite(db.queries.BindSpecRouteWork(ctx, sqlgen.BindSpecRouteWorkParams{
		OrgID: db.org(), PlanID: postgresID(work.ID(plan)), RouteID: postgresID(target), StepNo: step,
		BaseGeneration: expected, RouteGeneration: base + 1,
	})); err != nil {
		return err
	}
	if base == 0 {
		return configurationWrite(db.queries.MarkNewSpecRoutePending(ctx, sqlgen.MarkNewSpecRoutePendingParams{
			OrgID: db.org(), PlanID: postgresID(work.ID(plan)), RouteID: postgresID(target),
		}))
	}
	return stageRouteSet(ctx, db, plan, target, base, input, state)
}

// ReadSpecRouteWork resolves only the numbered route document bound to this approved operation.
func (store *Store) ReadSpecRouteWork(ctx context.Context, notice ports.DispatchNotice) (ports.SpecRouteWork, bool, error) {
	var result ports.SpecRouteWork
	var found bool
	if notice.Step > math.MaxInt32 || notice.TrustGeneration > math.MaxInt64 {
		return result, false, errcode.WORK003
	}
	err := store.inWorkerTx(ctx, notice.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.ReadSpecRouteDelivery(ctx, sqlgen.ReadSpecRouteDeliveryParams{
			OrgID: postgresID(notice.OrganizationID), OperationID: postgresID(ports.ID(notice.OperationID)),
			StepNo: signedStepNumber(uint32(notice.Step)), TrustGeneration: signedStepGeneration(uint64(notice.TrustGeneration)),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not load approved specification route", err)
		}
		found = true
		if row.Terminal {
			return nil
		}
		if !row.Current || len(row.OPlanDigest) != len(result.PlanDigest) {
			return errcode.WORK003
		}
		result = ports.SpecRouteWork{Notice: notice, PlanID: row.PlanID.Bytes, RouteID: row.RouteID.Bytes,
			ProjectID: row.ProjectID.Bytes, EnvironmentID: row.EnvironmentID.Bytes,
			Generation: work.Generation(unsignedCounter(row.WRouteGeneration)), Desired: row.Desired}
		copy(result.PlanDigest[:], row.OPlanDigest)
		return nil
	})
	return result, found, err
}
