package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	cpSigner "github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type EdgeWorkPublisher func(context.Context, ports.SignedEnvelope) error
type RouteFinalizer func(context.Context, ports.RouteCompletion) error

func edgeDispatch(store *postgres.Store, holder work.ID, signer cpipc.StepSigner,
	publish EdgeWorkPublisher, finalize RouteFinalizer, network routeNetworkDispatch, next ports.DispatchHandler) ports.DispatchHandler {
	return func(ctx context.Context, notice ports.DispatchNotice) error {
		key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
			Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: holder}
		if handled, err := network.handle(ctx, key); handled || err != nil {
			return err
		}
		ready, err := store.ReadyRouteDeletion(ctx, key)
		if err != nil {
			return err
		}
		if ready != nil {
			return finalizeCompletedRoute(ctx, store, finalize, key, *ready)
		}
		intent, err := store.EdgeWork(ctx, key, agentwire.BindApprovedRouteBackends)
		if err != nil {
			return err
		}
		if intent == nil {
			return next(ctx, notice)
		}
		if intent.Binding.Remove && finalize == nil {
			return cpipc.ErrConfig
		}
		if err := dispatchEdgeWork(ctx, store, signer, publish, key, *intent); err != nil || !intent.Binding.Remove {
			return err
		}
		// The same River delivery resumes finalization after the signed removal receipt commits.
		return routeDeletionPending{}
	}
}

func dispatchEdgeWork(ctx context.Context, store *postgres.Store, signer cpipc.StepSigner, publish EdgeWorkPublisher,
	key ports.StepKey, intent postgres.EdgeWork) error {
	env, err := cpSigner.PrepareEdgeWork(intent.Binding, intent.CanonicalInput)
	if err != nil {
		return err
	}
	if err := store.EnsureStep(ctx, key, env.Digest(), intent.Binding.Target, intent.Binding.Agent); err != nil {
		return err
	}
	fence, err := store.Acquire(ctx, key)
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = store.ResumeEdgeLease(ctx, key, env.Digest())
	}
	if err != nil {
		return err
	}
	if err := store.PrepareEdgeWork(ctx, fence, intent, agentwire.BindApprovedRouteBackends); err != nil {
		return err
	}
	approved := ports.ApprovedStepRef{Key: key, Fence: fence}
	signed, err := signer.SignApprovedStep(ctx, approved)
	if err != nil {
		return err
	}
	envelope := new(agentwire.SignedEnvelope)
	if err := agentwire.Decode(ports.WirePayload(signed).Bytes(), envelope); err != nil || envelope.ExpiresAt.CheckValid() != nil {
		return cpipc.ErrDenied
	}
	return publishEdgeWork(ctx, envelope.ExpiresAt.AsTime(), signed, publish)
}

func publishEdgeWork(ctx context.Context, expires time.Time, envelope ports.SignedEnvelope, publish EdgeWorkPublisher) error {
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for ctx.Err() == nil {
		err := publish(ctx, envelope)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, cpipc.ErrUnavailable):
			return err
		}
		select {
		case <-ctx.Done():
		case <-retry.C:
		}
	}
	return errcode.WORK002
}

type routeDeletionPending struct{}

func (routeDeletionPending) Error() string             { return "route deletion needs a committed receipt" }
func (routeDeletionPending) RetryAfter() time.Duration { return time.Second }

func finalizeCompletedRoute(ctx context.Context, store *postgres.Store, finalize RouteFinalizer, key ports.StepKey, ready ports.RouteCompletion) error {
	if finalize == nil {
		return cpipc.ErrConfig
	}
	if err := finalize(ctx, ready); err != nil {
		return err
	}
	return store.FinishFinalizedRoute(ctx, key, ready)
}
