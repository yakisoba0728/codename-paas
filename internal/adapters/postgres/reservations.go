package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"

	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ObservedCapacity func(context.Context, ports.TenantTx, work.ID) ([]placement.Candidate, error)

type ReservationStore struct {
	Store    *Store
	Capacity ObservedCapacity
	IDs      ports.IDSource
}

func (r ReservationStore) Reserve(ctx context.Context, scope model.TenantScope, operation model.OperationID, id work.ID,
	resolve func(placement.Snapshot) (placement.Plan, error)) (placement.Plan, error) {
	if r.Store == nil || r.Store.role != Worker || r.Capacity == nil || r.IDs == nil || resolve == nil ||
		scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		scope.Ref().InstallationID != r.Store.installation || id == (work.ID{}) || operation == (model.OperationID{}) {
		return placement.Plan{}, ErrTenantScope
	}
	var plan placement.Plan
	err := r.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		plan, err = r.reserve(ctx, tx.(*tenantTx), operation, id, resolve)
		return err
	})
	return plan, err
}

func (r ReservationStore) reserve(ctx context.Context, db *tenantTx, op model.OperationID, id work.ID,
	resolve func(placement.Snapshot) (placement.Plan, error)) (placement.Plan, error) {
	ref := db.session.scope.Ref()
	org := postgresID(ref.OrganizationID)
	// A target can belong to more than one group, so capacity checks share a tenant lock.
	if err := db.queries.LockReleaseApplication(ctx, ref.OrganizationID.String()+"/capacity"); err != nil {
		return placement.Plan{}, databaseError("could not lock runtime capacity", err)
	}
	source := "reservation/" + work.ID(op).String() + "/" + id.String()
	params := sqlgen.ReadReservationPlanParams{
		OrgID: org, ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), Source: source,
	}
	prior, err := db.queries.ReadReservationPlan(ctx, params)
	if err == nil {
		var record reservedPlan
		err := json.Unmarshal(prior, &record)
		return record.Plan, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return placement.Plan{}, databaseError("could not read accepted reservation", err)
	}
	placementRow, err := db.queries.ReadReservationPlacement(ctx, sqlgen.ReadReservationPlacementParams{
		OrgID: org, ProjectID: params.ProjectID, EnvironmentID: params.EnvironmentID, ID: postgresID(id), ID_2: postgresID(work.ID(op)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return placement.Plan{}, errcode.RES001
	}
	if err != nil {
		return placement.Plan{}, databaseError("could not validate reservation placement", err)
	}
	snapshot, existing, err := r.reservationSnapshot(ctx, db, org, id, placementRow)
	if err != nil {
		return placement.Plan{}, err
	}
	plan, err := resolve(snapshot)
	if err != nil {
		return placement.Plan{}, err
	}
	if plan.PlacementID != id || plan.Generation != snapshot.Generation {
		return placement.Plan{}, errcode.PLAN003
	}
	if err := r.commitReservations(ctx, db, params, placementRow, existing, plan); err != nil {
		return placement.Plan{}, err
	}
	return plan, nil
}

func (r ReservationStore) reservationSnapshot(ctx context.Context, db *tenantTx, org pgtype.UUID, id work.ID,
	row sqlgen.ReadReservationPlacementRow) (placement.Snapshot, []sqlgen.ReadAssignmentReservationsRow, error) {
	generation := work.Generation(unsignedCounter(row.GroupGeneration))
	if generation == 0 {
		return placement.Snapshot{}, nil, errcode.RES001
	}
	result := placement.Snapshot{Generation: generation}
	available, err := r.Capacity(ctx, db, row.GroupID.Bytes)
	if err != nil {
		return result, nil, err
	}
	members, err := db.queries.ReadPlacementCapacities(ctx, sqlgen.ReadPlacementCapacitiesParams{OrgID: org, GroupID: row.GroupID})
	if err != nil {
		return result, nil, databaseError("could not read placement capacities", err)
	}
	known := make(map[work.ID]placement.Candidate, len(available))
	for _, candidate := range available {
		known[candidate.Target.Ref.TargetID] = candidate
	}
	for _, member := range members {
		candidate, ok := known[member.ID.Bytes]
		if !ok || candidate.Target.NodeID != member.ServerID.Bytes || member.CpuInUse < 0 || member.MemoryInUse < 0 {
			continue
		}
		candidate.Free.CPUMillis -= min(candidate.Free.CPUMillis, uint64(member.CpuInUse))
		candidate.Free.MemoryBytes -= min(candidate.Free.MemoryBytes, uint64(member.MemoryInUse))
		result.Members = append(result.Members, candidate)
	}
	assigned, err := db.queries.ReadAssignmentReservations(ctx, sqlgen.ReadAssignmentReservationsParams{OrgID: org, PlacementID: postgresID(id)})
	if err != nil {
		return result, nil, databaseError("could not read active slot assignments", err)
	}
	for _, a := range assigned {
		candidate, available := known[a.TargetID.Bytes]
		if !available || a.Slot <= 0 || a.CpuMillicores < 0 || a.MemoryBytes < 0 {
			return result, nil, errcode.RUN002
		}
		result.Assigned = append(result.Assigned, placement.Slot{
			Number: uint32(a.Slot), HostID: a.ServerID.Bytes, Target: candidate.Target.Ref,
			Allocated: placement.Capacity{CPUMillis: uint64(a.CpuMillicores), MemoryBytes: uint64(a.MemoryBytes)},
		})
	}
	claims, err := db.queries.ReadActiveClaimAssignments(ctx, sqlgen.ReadActiveClaimAssignmentsParams{
		OrgID: org, EnvironmentID: postgresID(db.session.scope.Ref().EnvironmentID),
	})
	if err != nil {
		return result, nil, databaseError("could not read active volume assignment", err)
	}
	for _, claim := range claims {
		result.Claims = append(result.Claims, placement.Claim{
			PlacementID: claim.PlacementID.Bytes, ID: claim.ClaimID.Bytes, HostID: claim.ServerID.Bytes, TargetID: claim.TargetID.Bytes,
		})
	}
	return result, assigned, nil
}

type temporaryReservation struct {
	ID         pgtype.UUID
	Target     pgtype.UUID
	Stable     pgtype.UUID
	Assignment pgtype.UUID
}

type reservedPlan struct {
	Plan      placement.Plan
	Temporary []temporaryReservation
}

func (r ReservationStore) commitReservations(ctx context.Context, db *tenantTx, scope sqlgen.ReadReservationPlanParams,
	row sqlgen.ReadReservationPlacementRow, existing []sqlgen.ReadAssignmentReservationsRow, plan placement.Plan) error {
	bySlot := make(map[uint32]sqlgen.ReadAssignmentReservationsRow, len(existing))
	for _, old := range existing {
		if old.Slot <= 0 {
			return errcode.PLATFORM001
		}
		bySlot[uint32(old.Slot)] = old
	}
	reserved := reservedPlan{Plan: plan}
	for _, item := range plan.Reservations {
		old := bySlot[item.Slot.Number]
		id, err := r.reserveSlot(ctx, db, scope, row, plan.PlacementID, item, old.ReservationID)
		if err != nil {
			return err
		}
		if item.Temporary {
			reserved.Temporary = append(reserved.Temporary, temporaryReservation{
				ID: id, Target: postgresID(item.Slot.Target.TargetID), Stable: old.ReservationID, Assignment: old.ID,
			})
		}
	}
	data, err := json.Marshal(reserved)
	if err != nil {
		return err
	}
	return databaseError("could not record accepted reservation", db.queries.InsertReservationPlan(ctx, sqlgen.InsertReservationPlanParams{
		OrgID: scope.OrgID, ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID, Source: scope.Source, Payload: data,
	}))
}

func (r ReservationStore) reserveSlot(ctx context.Context, db *tenantTx, scope sqlgen.ReadReservationPlanParams,
	row sqlgen.ReadReservationPlacementRow, placementID work.ID, item placement.Reservation, existing pgtype.UUID) (pgtype.UUID, error) {
	capacity, slot := item.Capacity, item.Slot
	if capacity.CPUMillis > math.MaxInt64 || capacity.MemoryBytes > math.MaxInt64 || slot.Number < 1 || slot.Number > 500 ||
		(item.Temporary && !existing.Valid) {
		return pgtype.UUID{}, errcode.RUN002
	}
	target := postgresID(slot.Target.TargetID)
	cpu, memory := int64(capacity.CPUMillis), int64(capacity.MemoryBytes)
	if existing.Valid && !item.Temporary {
		count, err := db.queries.IncreaseSlotReservation(ctx, sqlgen.IncreaseSlotReservationParams{
			OrgID: scope.OrgID, TargetID: target, ID: existing, Cpu: cpu, Memory: memory,
		})
		return existing, affected("could not increase reserved slot capacity", count, err)
	}
	reservation, err := r.IDs.New()
	if err != nil {
		return pgtype.UUID{}, err
	}
	stamp := postgresID(reservation)
	if err := db.queries.InsertSlotReservation(ctx, sqlgen.InsertSlotReservationParams{
		OrgID: scope.OrgID, TargetID: target, ID: stamp, CpuMillicores: cpu, MemoryBytes: memory,
	}); err != nil {
		return pgtype.UUID{}, databaseError("could not reserve slot capacity", err)
	}
	if item.Temporary {
		return stamp, nil
	}
	assignment, err := r.IDs.New()
	if err != nil {
		return pgtype.UUID{}, err
	}
	return stamp, databaseError("could not assign reserved slot", db.queries.InsertReservedAssignment(ctx, sqlgen.InsertReservedAssignmentParams{
		OrgID: scope.OrgID, ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID, ApplicationID: row.ApplicationID,
		ID: postgresID(assignment), PlacementID: postgresID(placementID), GroupID: row.GroupID, Slot: int32(slot.Number),
		ServerID: postgresID(slot.HostID), TargetID: target, ReservationID: stamp,
	}))
}

func (r ReservationStore) CompleteDrain(ctx context.Context, scope model.TenantScope, app, placementID work.ID, token releases.Token) error {
	if r.Store == nil || r.Store.role != Worker || scope.Kind() != work.ScopeEnvironment || scope.Subject().Kind() != model.SubjectSystem ||
		scope.Ref().InstallationID != r.Store.installation || token.Target.Kind != work.RuntimeDocker || token.Phase != releases.Drain {
		return ErrTenantScope
	}
	return r.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		ref := scope.Ref()
		if err := db.queries.LockReleaseApplication(ctx, ref.OrganizationID.String()+"/capacity"); err != nil {
			return databaseError("could not lock drained capacity", err)
		}
		position := rolloutPosition(ref, app)
		state, err := db.readRollout(ctx, position)
		if err != nil {
			return err
		}
		if !recordedDrain(state, placementID, token) {
			return errcode.WORK001
		}
		source := "reservation/" + token.OperationID.String() + "/" + placementID.String()
		payload, err := db.queries.ReadReservationPlan(ctx, sqlgen.ReadReservationPlanParams{
			OrgID: position.OrgID, ProjectID: position.ProjectID, EnvironmentID: position.EnvironmentID, Source: source,
		})
		if err != nil {
			return rowError("could not read drain reservation", err)
		}
		var record reservedPlan
		if err := json.Unmarshal(payload, &record); err != nil {
			return err
		}
		for _, candidate := range record.Temporary {
			if candidate.Target.Bytes == token.Target.TargetID {
				return db.promoteReservation(ctx, position.OrgID, candidate)
			}
		}
		return nil
	})
}

func recordedDrain(state releases.State, placementID work.ID, token releases.Token) bool {
	if state.Run == nil || state.Run.Plan.OperationID != token.OperationID {
		return false
	}
	deployment := slices.IndexFunc(state.Run.Plan.Deployments, func(item releases.Deployment) bool {
		return item.PlacementID == placementID && slices.ContainsFunc(item.Targets, func(target releases.Target) bool {
			return target.Ref == token.Target && target.ResourceID == token.Resource.ID
		})
	})
	return deployment >= 0 && slices.ContainsFunc(state.Run.Results, func(result releases.Result) bool {
		return result.Token == token && result.Effect == releases.Succeeded
	})
}

func (db *tenantTx) promoteReservation(ctx context.Context, org pgtype.UUID, candidate temporaryReservation) error {
	released, err := db.queries.ReplacementAlreadyReleased(ctx, sqlgen.ReplacementAlreadyReleasedParams{
		OrgID: org, ID: candidate.ID, TargetID: candidate.Target,
	})
	if err != nil || released {
		return databaseError("could not check temporary reservation", err)
	}
	count, err := db.queries.PromoteReplacementReservation(ctx, sqlgen.PromoteReplacementReservationParams{
		OrgID: org, ActiveReservation: candidate.Stable, AssignmentID: candidate.Assignment, TemporaryReservation: candidate.ID,
	})
	if err := affected("could not promote replacement capacity", count, err); err != nil {
		return err
	}
	count, err = db.queries.ReleaseReplacementReservation(ctx, sqlgen.ReleaseReplacementReservationParams{
		OrgID: org, ID: candidate.ID, TargetID: candidate.Target,
	})
	return affected("could not release drained capacity", count, err)
}
