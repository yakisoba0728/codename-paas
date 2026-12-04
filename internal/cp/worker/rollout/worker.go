// Package rollout coordinates a persisted rollout through approved and observed steps.
package rollout

import (
	"context"
	"errors"
	"slices"

	"github.com/codename-dev/codename/internal/domain/placement"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Application struct {
	Scope model.TenantScope
	ID    work.ID
}

// Approval loads immutable authorized inputs, including membership, revision provenance,
// secret usability and rollback policy, and checks current execution authority.
type Approval interface {
	Resolve(context.Context, Application, model.OperationID) (releases.Plan, error)
}

// Store serializes updates for the scoped application, committing only on nil.
type Store interface {
	Update(context.Context, Application, func(*releases.State) error) error
}

// Dispatch persists one delivery per full work token and rejects stale resource stamps.
// The consumer rechecks authorization and verifies data-plane readiness and drain before reporting.
type Dispatch interface {
	Submit(context.Context, Application, releases.Command) error
}

type Worker struct {
	Approval Approval
	Store    Store
	Dispatch Dispatch
}

func (w Worker) Start(ctx context.Context, app Application, operation model.OperationID) error {
	if !validApplication(app) || operation == (model.OperationID{}) {
		return errcode.RUN002
	}
	plan, err := w.Approval.Resolve(ctx, app, operation)
	if err != nil {
		return err
	}
	if plan.OperationID != work.ID(operation) {
		return errcode.WORK001
	}
	if store, ok := w.Store.(interface {
		StartRollout(context.Context, Application, releases.Plan) error
	}); ok {
		return store.StartRollout(ctx, app, plan)
	}
	return w.Store.Update(ctx, app, func(state *releases.State) error {
		return state.Start(plan)
	})
}

func (w Worker) Advance(ctx context.Context, app Application, operation model.OperationID) (bool, error) {
	if !validApplication(app) {
		return false, errcode.RUN002
	}
	var command releases.Command
	var submit bool
	err := w.Store.Update(ctx, app, func(state *releases.State) error {
		var err error
		command, submit, err = state.Next(work.ID(operation))
		return err
	})
	if err != nil || !submit {
		return false, err
	}
	if err := w.Dispatch.Submit(ctx, app, command); err != nil {
		return false, err
	}
	return true, nil
}

// Record is called with evidence accepted by the report verifier. Unknown work stays
// held until a fresh observation of the same command establishes its effect.
func (w Worker) Record(ctx context.Context, app Application, result releases.Result) error {
	if !validApplication(app) {
		return errcode.RUN002
	}
	return w.Store.Update(ctx, app, func(state *releases.State) error {
		return state.Record(result)
	})
}

// RecordVerified accepts the signed receipt projection produced by the work report verifier.
func (w Worker) RecordVerified(ctx context.Context, app Application, token releases.Token, verified runtime.StoredReceipt,
	previousStopped bool) error {
	key, receipt := verified.Key, verified.Receipt
	scope := app.Scope.Ref()
	if key.InstallationID != scope.InstallationID || key.OrganizationID != scope.OrganizationID ||
		key.OperationID != token.OperationID || key.Step != token.Sequence || key.TargetID != token.Target.TargetID ||
		verified.Target != token.Target || verified.WorkDigest == (work.Digest{}) || receipt.Resource != token.Resource {
		return errcode.WORK001
	}
	var effect releases.Effect
	switch receipt.Outcome {
	case runtime.OutcomeObserved:
		effect = releases.Succeeded
	case runtime.OutcomeRejected:
		effect = releases.Failed
	case runtime.OutcomeUnknown:
		effect = releases.Unknown
	default:
		return errcode.WORK001
	}
	return w.Record(ctx, app, releases.Result{
		Token: token, Effect: effect, ObservedAt: receipt.ObservedAt, PreviousStopped: previousStopped,
	})
}

func validApplication(app Application) bool {
	return app.Scope.Kind() == work.ScopeEnvironment && app.ID != (work.ID{})
}

// Reservations locks group capacity, active slots and claim ownership in one transaction.
// Same-operation retries return the committed plan. A conflicting operation changes the snapshot.
type Reservations interface {
	Reserve(context.Context, model.TenantScope, model.OperationID, work.ID,
		func(placement.Snapshot) (placement.Plan, error)) (placement.Plan, error)
}

func Reserve(ctx context.Context, store Reservations, scope model.TenantScope, operation model.OperationID,
	request placement.Request, approved placement.Plan) (placement.Plan, error) {
	if scope.Kind() != work.ScopeEnvironment || operation == (model.OperationID{}) || request.PlacementID == (work.ID{}) {
		return placement.Plan{}, errcode.RUN002
	}
	return store.Reserve(ctx, scope, operation, request.PlacementID, func(snapshot placement.Snapshot) (placement.Plan, error) {
		current, err := placement.Resolve(request, snapshot)
		if err != nil {
			return placement.Plan{}, err
		}
		if !current.Equal(approved) {
			return placement.Plan{}, errcode.RES002
		}
		return current, nil
	})
}

type ImageReferences struct {
	Releases []releases.State
	InUse    []work.Digest
}

// ImageStore holds the digest against new reservations and pulls through deletion,
// and returns an error when a complete authoritative reference snapshot is unavailable.
type ImageStore interface {
	WithDigest(context.Context, work.Digest, func(context.Context, ImageReferences) error) error
}

type ImageDeleter interface {
	Delete(context.Context, work.Digest) error
}

func DeleteUnusedImage(ctx context.Context, store ImageStore, deleter ImageDeleter, digest work.Digest) error {
	if digest == (work.Digest{}) {
		return errcode.RUN002
	}
	return store.WithDigest(ctx, digest, func(ctx context.Context, refs ImageReferences) error {
		if slices.Contains(refs.InUse, digest) || slices.ContainsFunc(refs.Releases, func(state releases.State) bool {
			return state.ProtectsDigest(digest)
		}) {
			return errcode.RES002
		}
		return deleter.Delete(ctx, digest)
	})
}

// ImageGC enumerates registry-owned deletion candidates. ImageStore must recheck
// all rollout and runtime references under its digest lock at deletion time.
type ImageGC struct {
	Candidates func(context.Context) ([]work.Digest, error)
	Store      ImageStore
	Registry   ImageDeleter
}

func (g ImageGC) Run(ctx context.Context) error {
	if g.Candidates == nil || g.Store == nil || g.Registry == nil {
		return errcode.REQ006
	}
	candidates, err := g.Candidates(ctx)
	if err != nil {
		return err
	}
	for _, digest := range candidates {
		err := DeleteUnusedImage(ctx, g.Store, g.Registry, digest)
		if err != nil && !errors.Is(err, errcode.RES002) {
			return err
		}
	}
	return nil
}
