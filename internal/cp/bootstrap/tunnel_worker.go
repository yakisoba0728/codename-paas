package bootstrap

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type TunnelConnector struct {
	ID     string
	Origin netip.Addr
}

type TunnelConnectorState struct {
	Current, Previous []TunnelConnector
}

// TunnelConnectorRuntime applies the approved connector on the edge and
// returns the node's connector identity evidence. Credential references in work
// are resolved on the execution boundary.
type TunnelConnectorRuntime interface {
	Ensure(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) (TunnelConnectorState, error)
	RetirePrevious(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) error
	Stop(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) error
}

type TunnelWorkerDependencies struct {
	currentKeys func() *secrets.StorageKeyring
	Keys        *secrets.StorageKeyring
	Connectors  TunnelConnectorRuntime
	Egress      ports.Egress
	Materials   ports.ProviderMaterialIntake
	Finalizer   ports.ProviderTunnelFinalizer
}

type TunnelWorker struct {
	Store        *postgres.Store
	Installation ports.ID
	Holder       ports.ID
	Next         ports.DispatchHandler
	TunnelWorkerDependencies
}

func (w TunnelWorker) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	if w.currentKeys != nil {
		w.Keys = w.currentKeys()
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: w.Holder}
	state, err := w.Store.TunnelWorkStep(ctx, key)
	if err != nil {
		return err
	}
	if !state.Found {
		if w.Next == nil {
			return errcode.WORK001
		}
		return w.Next(ctx, notice)
	}
	// A possibly lost token is invalidated at the provider even while no edge
	// executor is connected; only the connector hand-over waits for the edge.
	if w.Finalizer == nil || w.Keys == nil || w.Egress == nil || w.Materials == nil || (w.Connectors == nil && !state.IssuancePending) {
		return edgeWorkerPending{}
	}
	if state.Complete {
		if state.ReconcileComplete {
			return w.Finalizer.FinalizeTunnel(ctx, key.OrganizationID, key.OperationID)
		}
		return nil
	}
	edge := w.Connectors != nil
	if connector, ok := w.Connectors.(interface{ Accepts(ports.ID, ports.ID) bool }); ok && !connector.Accepts(key.OrganizationID, state.Group) {
		edge = false
	}
	if !edge && !state.IssuancePending {
		return edgeWorkerPending{}
	}
	if !state.RetryPending {
		if err := w.Store.EnsureStep(ctx, key, state.Digest, ports.ID{}, ports.ID{}); err != nil {
			return err
		}
	}
	acquire := w.Store.Acquire
	if state.Action != "planTunnelDelete" {
		acquire = w.Store.AcquireProviderStep
	}
	lease, err := acquire(ctx, key)
	if err != nil {
		return err
	}
	return w.execute(ctx, lease, edge)
}

func (w TunnelWorker) execute(ctx context.Context, lease ports.LeaseFence, edge bool) error {
	bounded, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	work, ready, err := w.Store.BeginTunnelWork(bounded, lease)
	if err != nil || !ready {
		return err
	}
	bounded = ports.WithProviderSend(bounded, work.CheckSend)
	step := ports.ApprovedStepRef{Key: lease.Key, Fence: lease}
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: work.Organization}
	var count int32
	var effectErr error
	err = w.Keys.WithProviderVersion(scope, work.Credential, work.Payload, func(value secretvalue.Value) error {
		count, effectErr = w.act(bounded, step, work, value, edge)
		return nil
	})
	err = errors.Join(err, effectErr)
	if errors.Is(err, edgeWorkerPending{}) {
		return edgeWorkerPending{}
	}
	var delayed ports.ProviderMaterialRetry
	if errors.As(err, &delayed) {
		if holdErr := w.Store.HoldProviderRetry(ctx, lease, delayed); holdErr != nil {
			return holdErr
		}
		return delayed
	}
	var blocked ports.ProviderSendBlocked
	if errors.As(err, &blocked) && !blocked.PreviouslySent {
		if clearErr := w.Store.ClearProviderAttempt(ctx, lease); clearErr != nil {
			return clearErr
		}
		return blocked
	}
	switch outcome, retry := tunnelOutcome(err); {
	case retry:
		return err
	default:
		if err := w.Store.CompleteTunnelWork(bounded, lease, outcome, count); err != nil {
			return err
		}
		if outcome != runtime.OutcomeObserved {
			return nil
		}
	}
	return w.Finalizer.FinalizeTunnel(ctx, work.Organization, lease.Key.OperationID)
}

func tunnelOutcome(err error) (runtime.Outcome, bool) {
	if err == nil {
		return runtime.OutcomeObserved, false
	}
	if unknownProviderOutcome(err) {
		return runtime.OutcomeUnknown, false
	}
	if retryableProviderFailure(err) {
		return 0, true
	}
	return runtime.OutcomeRejected, false
}

func unknownProviderOutcome(err error) bool {
	var unknown interface{ OutcomeUnknown() bool }
	return errors.As(err, &unknown) && unknown.OutcomeUnknown()
}

func retryableProviderFailure(err error) bool {
	var retry interface{ Retryable() bool }
	return errors.As(err, &retry) && retry.Retryable()
}

func (w TunnelWorker) act(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork, token secretvalue.Value, edge bool) (int32, error) {
	if runtime, ok := w.Connectors.(interface {
		Check(context.Context, ports.ApprovedStepRef, postgres.TunnelWork) error
	}); ok && edge {
		if err := runtime.Check(ctx, step, work); err != nil {
			return 0, err
		}
	}
	client, err := cloudflare.New(w.Egress, cloudflare.Scope{
		InstallationID: w.Installation, Account: ports.ProviderAccountRef(work.Account), AccountID: work.AccountName,
	}, token)
	if err != nil {
		return 0, err
	}
	owner := ports.OwnerProof{InstallationID: w.Installation, Marker: work.Tunnel.String()}
	binding := cloudflare.TunnelBinding{Group: ports.PlacementGroupRef(work.Group), Owner: owner}
	if work.Remote != (ports.ID{}) {
		binding.Ref = ports.ProviderTunnelRef(work.Remote.String())
	}
	tunnel, err := client.Tunnel(binding, cloudflare.Rotation{})
	if err != nil {
		return 0, err
	}
	issued := IssuedMaterial{Keys: w.Keys, Intake: w.Materials, Approval: func(ctx context.Context, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
		approved, err := w.Store.ReadProviderMaterialApproval(ctx, w.Installation, step)
		approved.AttemptStartedAt = work.AttemptStartedAt
		return approved, err
	}}
	switch string(work.Action) {
	case "planTunnelConnect":
		remote, err := w.connect(ctx, step, work, tunnel, owner, issued)
		if err != nil {
			return 0, err
		}
		work.Remote = remote
		binding.Ref = ports.ProviderTunnelRef(remote.String())
		return w.observeConnectors(ctx, step, work, tunnel, binding)
	case "planTunnelRotate":
		return w.rotate(ctx, step, work, client, tunnel, binding, issued, edge)
	case "planTunnelDelete":
		return 0, w.remove(ctx, step, work, tunnel, binding)
	default:
		return 0, errcode.TUN001
	}
}

func (w TunnelWorker) connect(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork,
	tunnel *cloudflare.Tunnel, owner ports.OwnerProof, issued IssuedMaterial) (ports.ID, error) {
	receipt, err := tunnel.EnsureBound(ctx, ports.PlacementGroupRef(work.Group), ports.OwnedTunnelIntent{
		Owner: owner, Account: ports.ProviderAccountRef(work.Account),
	})
	if err != nil {
		return ports.ID{}, err
	}
	remote, err := workIDFromRemote(receipt.Ref)
	if err != nil {
		return remote, err
	}
	if err := w.Store.SaveTunnelRemote(ctx, step.Fence, remote); err != nil {
		// With a verified fresh ID but a failed commit, make no further changes.
		return remote, unconfirmedTunnel{}
	}
	return remote, issued.Connector(tunnel, work.Tunnel, receipt.Ref)(ctx, step)
}

func workIDFromRemote(remote ports.ProviderTunnelRef) (ports.ID, error) {
	ref, err := work.ParseID(string(remote))
	if err != nil {
		return ref, unconfirmedTunnel{}
	}
	return ref, nil
}

func (w TunnelWorker) rotate(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork, client *cloudflare.Client,
	tunnel *cloudflare.Tunnel, binding cloudflare.TunnelBinding, issued IssuedMaterial, edge bool) (int32, error) {
	if err := issued.RotateConnector(client, work.Tunnel, binding)(ctx, step); err != nil {
		return 0, err
	}
	if !edge {
		if err := w.Store.ReleaseLocalStep(ctx, step.Fence); err != nil {
			return 0, err
		}
		return 0, edgeWorkerPending{}
	}
	if work.Compromised && !work.ConnectionsRetired {
		if err := tunnel.DisconnectOwned(ctx, binding.Ref, binding.Owner, ""); err != nil {
			return 0, err
		}
		if err := verifyOwnedConnectionsEmpty(ctx, tunnel, binding.Ref); err != nil {
			return 0, err
		}
		if err := w.Store.MarkTunnelConnectionsRetired(ctx, step.Fence); err != nil {
			return 0, unconfirmedTunnel{}
		}
	}
	return w.observeConnectors(ctx, step, work, tunnel, binding)
}

func (w TunnelWorker) observeConnectors(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork,
	tunnel *cloudflare.Tunnel, binding cloudflare.TunnelBinding) (int32, error) {
	work.Connector = work.Material
	state, err := w.Connectors.Ensure(ctx, step, work)
	if err != nil {
		return 0, err
	}
	if err := verifyConnectors(ctx, tunnel, binding.Ref, state.Current, state.Previous); err != nil {
		return 0, err
	}
	if work.Action == "planTunnelRotate" {
		if err := w.Connectors.RetirePrevious(ctx, step, work); err != nil {
			return 0, err
		}
		if !work.Compromised {
			for _, connector := range state.Previous {
				if err := tunnel.DisconnectOwned(ctx, binding.Ref, binding.Owner, connector.ID); err != nil {
					return 0, err
				}
			}
		}
		if err := verifyConnectors(ctx, tunnel, binding.Ref, state.Current, nil); err != nil {
			return 0, err
		}
	}
	count := len(state.Current)
	if count > math.MaxInt32 {
		return 0, errcode.TUN001
	}
	return int32(count), nil
}

func verifyConnectors(ctx context.Context, tunnel *cloudflare.Tunnel, ref ports.ProviderTunnelRef,
	current, previous []TunnelConnector) error {
	if len(current) == 0 || len(current) > 25 || len(previous) > 25 {
		return errcode.TUN001
	}
	connections, err := tunnel.Connections(ctx, ref)
	if err != nil {
		return err
	}
	approved := make(map[string]netip.Addr, len(current)+len(previous))
	for _, group := range [][]TunnelConnector{current, previous} {
		for _, item := range group {
			if _, exists := approved[item.ID]; exists || !item.Origin.IsValid() {
				return errcode.TUN001
			}
			approved[item.ID] = item.Origin
		}
	}
	seen := make(map[string]bool, len(current))
	for _, connection := range connections {
		if approved[connection.ID] != connection.Origin {
			return unconfirmedTunnel{}
		}
		if !connection.Pending {
			seen[connection.ID] = true
		}
	}
	for _, connector := range current {
		if !seen[connector.ID] {
			return pendingTunnel{}
		}
	}
	return nil
}

func (w TunnelWorker) remove(ctx context.Context, step ports.ApprovedStepRef, work postgres.TunnelWork,
	tunnel *cloudflare.Tunnel, binding cloudflare.TunnelBinding) error {
	if err := w.Connectors.Stop(ctx, step, work); err != nil {
		return err
	}
	if binding.Ref == "" {
		return nil
	}
	if err := tunnel.DisconnectOwned(ctx, binding.Ref, binding.Owner, ""); err != nil {
		return err
	}
	if err := verifyOwnedConnectionsEmpty(ctx, tunnel, binding.Ref); err != nil {
		return err
	}
	return tunnel.DeleteOwned(ctx, binding.Ref, binding.Owner)
}

func verifyOwnedConnectionsEmpty(ctx context.Context, tunnel *cloudflare.Tunnel, ref ports.ProviderTunnelRef) error {
	connections, err := tunnel.Connections(ctx, ref)
	if cloudflare.TunnelMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(connections) != 0 {
		return pendingTunnel{}
	}
	return nil
}

type unconfirmedTunnel struct{}

func (unconfirmedTunnel) Error() string        { return errcode.TUN001.Error() }
func (unconfirmedTunnel) OutcomeUnknown() bool { return true }

type pendingTunnel struct{}

func (pendingTunnel) Error() string             { return errcode.TUN001.Error() }
func (pendingTunnel) Retryable() bool           { return true }
func (pendingTunnel) RetryAfter() time.Duration { return 5 * time.Second }
