package traefik

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (r *Renderer) LastKnownRoute(ctx context.Context, id runtime.ID) (runtime.LastKnownRoute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return runtime.LastKnownRoute{}, err
	}
	route, err := r.known(runtime.ResourceRef{ID: id})
	return runtime.LastKnownRoute(route.Handle), err
}

func (r *Renderer) Remove(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.RouteReceipt, error) {
	action, ok := envelope.Action().(interface {
		routeAction
		RouteRemoval() bool
	})
	if !ok || !action.RouteRemoval() || envelope.Action().Kind() != work.ActionApplyRoute ||
		envelope.Target().Kind != work.RuntimeDocker || (r.target != (runtime.TargetRef{}) && envelope.Target() != r.target) ||
		(r.installation != (runtime.ID{}) && envelope.Key().InstallationID != r.installation) {
		return runtime.RouteReceipt{}, ErrRoute
	}
	intent := action.RouteIntent()
	ref := intent.Resource
	if !runtime.ValidResource(ref) || ref != envelope.Action().Resource() || len(intent.Backends) != 0 || !validHost(intent.Hostname) {
		return runtime.RouteReceipt{}, ErrRoute
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.removeRoute(ctx, intent)
}

func (r *Renderer) removeRoute(ctx context.Context, intent runtime.RouteIntent) (runtime.RouteReceipt, error) {
	ref := intent.Resource
	previous, err := r.known(ref)
	if err != nil {
		return runtime.RouteReceipt{}, err
	}
	if previous.Removed && ref == previous.Handle.Resource && previous.Hostname == intent.Hostname {
		return previous.Receipt, nil
	}
	if ctx.Err() != nil || r.recoveryRequired {
		return runtime.RouteReceipt{}, ErrRoute
	}
	if previous.Document == nil {
		if _, err := r.root.Lstat(activePath(ref)); !errors.Is(err, fs.ErrNotExist) {
			return runtime.RouteReceipt{}, ErrRoute
		}
		return r.rememberRemoval(intent, time.Now().UTC())
	}
	if previous.Hostname != intent.Hostname ||
		ref.Generation <= previous.Handle.Resource.Generation || ref.Fence <= previous.Handle.Resource.Fence ||
		r.owners[intent.Hostname] != ref.ID {
		return runtime.RouteReceipt{}, ErrRoute
	}

	when, err := r.withdraw(ctx, ref, intent.Hostname)
	if err == nil {
		var receipt runtime.RouteReceipt
		receipt, err = r.rememberRemoval(intent, when)
		if receipt.Resource == ref {
			delete(r.owners, intent.Hostname)
			return receipt, err
		}
	}
	if restoreErr := r.restore(ctx, previous.routeConfig, previous); restoreErr != nil {
		r.recoveryRequired, r.recoveryCandidate, r.recoveryPrior = true, previous.routeConfig, previous
		return runtime.RouteReceipt{}, errors.Join(err, ErrRollback, restoreErr)
	}
	return runtime.RouteReceipt{}, errors.Join(runtime.ErrRouteRestored, err)
}

func (r *Renderer) rememberRemoval(intent runtime.RouteIntent, when time.Time) (runtime.RouteReceipt, error) {
	receipt := runtime.RouteReceipt{Resource: intent.Resource, AppliedAt: when}
	document := []byte("{}")
	tombstone := routeConfig{Hostname: intent.Hostname, Document: document,
		Handle: runtime.PreparedRoute{Resource: intent.Resource, Digest: sha256.Sum256(document)}}
	if err := r.writeConfirmed(confirmedRoute{routeConfig: tombstone, Receipt: receipt, Removed: true}); err != nil {
		return runtime.RouteReceipt{}, err
	}
	return receipt, r.syncDir(stageDir)
}

func (r *Renderer) withdraw(ctx context.Context, ref runtime.ResourceRef, host runtime.ApprovedHostname) (time.Time, error) {
	if err := r.removeActive(ref); err != nil {
		return time.Time{}, err
	}
	if err := r.syncDir(watchDir); err != nil {
		return time.Time{}, err
	}
	return r.waitForRoute(ctx, host, "")
}

func (r *Renderer) removeActive(ref runtime.ResourceRef) error {
	err := r.root.Remove(activePath(ref))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
