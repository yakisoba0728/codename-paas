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
		if done, err := finalizeRouteDeletion(ctx, store, finalize, key); done || err != nil {
			return err
		}
		intent, settled, err := routeWork(ctx, store, key)
		if err != nil || settled {
			return err
		}
		if intent == nil {
			return next(ctx, notice)
		}
		if intent.Binding.Remove && finalize == nil {
			return cpipc.ErrConfig
		}
		err = dispatchEdgeWork(ctx, store, signer, publish, key, *intent)
		if !intent.Binding.Remove {
			return err
		}
		return settleRouteRemoval(ctx, store, finalize, key, err)
	}
}

// routeDeletions is what finalizing a signed route removal reads and writes.
type routeDeletions interface {
	ReadyRouteDeletion(context.Context, ports.StepKey) (*ports.RouteCompletion, error)
	FinishFinalizedRoute(context.Context, ports.StepKey, ports.RouteCompletion) error
}

// finalizeRouteDeletion finalizes a route removal whose receipt has committed
// and reports whether it did.
func finalizeRouteDeletion(ctx context.Context, store routeDeletions, finalize RouteFinalizer, key ports.StepKey) (bool, error) {
	ready, err := store.ReadyRouteDeletion(ctx, key)
	if err != nil || ready == nil {
		return false, err
	}
	return true, finalizeCompletedRoute(ctx, store, finalize, key, *ready)
}

// settleRouteRemoval decides a removal delivery after its envelope dispatch.
// The same River delivery resumes finalization after the signed removal
// receipt commits; no other delivery of the step follows. A receipt that
// commits between the readiness check and the step lease ends the dispatch
// with a completed step, so that delivery finalizes it instead of ending.
func settleRouteRemoval(ctx context.Context, store routeDeletions, finalize RouteFinalizer, key ports.StepKey, dispatched error) error {
	if dispatched == nil {
		return routeDeletionPending{}
	}
	if !errors.Is(dispatched, postgres.ErrAlreadyDone) {
		return dispatched
	}
	if done, err := finalizeRouteDeletion(ctx, store, finalize, key); done || err != nil {
		return err
	}
	return dispatched
}

// routeWork returns the K Gateway route work of a K group route and the
// Docker edge route work otherwise. A K connector without the route agreement
// ends the step here, and settled reports it.
func routeWork(ctx context.Context, store *postgres.Store, key ports.StepKey) (*postgres.EdgeWork, bool, error) {
	intent, kubernetes, err := store.KubernetesRouteWork(ctx, key, agentwire.EncodeKubernetesRouteWork)
	if errors.Is(err, postgres.ErrKubernetesRouteCapability) {
		return nil, true, failKubernetesRouteCapability(ctx, store, key)
	}
	if err != nil || kubernetes {
		return intent, false, err
	}
	intent, err = store.EdgeWork(ctx, key, agentwire.BindApprovedRouteBackends)
	return intent, false, err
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
	if intent.Binding.Kubernetes {
		err = store.PrepareKubernetesRouteWork(ctx, fence, intent, agentwire.EncodeKubernetesRouteWork)
	} else {
		err = store.PrepareEdgeWork(ctx, fence, intent, agentwire.BindApprovedRouteBackends)
	}
	if errors.Is(err, postgres.ErrKubernetesRouteCapability) {
		return failKubernetesRouteCapability(ctx, store, key)
	}
	if err != nil {
		return err
	}
	approved := ports.ApprovedStepRef{Key: key, Fence: fence}
	signed, err := signer.SignApprovedStep(ctx, approved)
	if err != nil && intent.Binding.Kubernetes {
		// The signer reads the agreement again. A denial for a missing
		// agreement ends the operation here instead of in River retries.
		if _, _, again := store.KubernetesRouteWork(ctx, key, agentwire.EncodeKubernetesRouteWork); errors.Is(again, postgres.ErrKubernetesRouteCapability) {
			return failKubernetesRouteCapability(ctx, store, key)
		}
	}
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

func finalizeCompletedRoute(ctx context.Context, store routeDeletions, finalize RouteFinalizer, key ports.StepKey, ready ports.RouteCompletion) error {
	if finalize == nil {
		return cpipc.ErrConfig
	}
	if err := finalize(ctx, ready); err != nil {
		return err
	}
	return store.FinishFinalizedRoute(ctx, key, ready)
}

// failKubernetesRouteCapability ends a K route whose connector did not agree
// kubernetes-gateway-route (E-RUN-001). It is not retried (판정 7).
func failKubernetesRouteCapability(ctx context.Context, store *postgres.Store, key ports.StepKey) error {
	err := store.FailKubernetesRouteCapability(ctx, key)
	if errors.Is(err, postgres.ErrAlreadyDone) {
		return nil
	}
	return err
}
