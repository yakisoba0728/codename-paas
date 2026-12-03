package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type connectorEdge struct {
	Organization, Group, Server work.ID
	Origin                      netip.Addr
}

type signedConnectors struct {
	store       *postgres.Store
	currentKeys func() *secrets.StorageKeyring
	signer      *cpipc.SignerClient
	publish     EdgeWorkPublisher
	edge        connectorEdge
}

func (r signedConnectors) Accepts(org, group work.ID) bool {
	return org == r.edge.Organization && group == r.edge.Group
}

func (r signedConnectors) Check(ctx context.Context, step ports.ApprovedStepRef, tunnel postgres.TunnelWork) error {
	server, err := r.store.TunnelConnectorTarget(ctx, step.Fence, tunnel)
	if err != nil {
		return err
	}
	if !r.Accepts(tunnel.Organization, tunnel.Group) || server != r.edge.Server {
		return errcode.TUN001
	}
	return nil
}

func (r signedConnectors) Ensure(ctx context.Context, parent ports.ApprovedStepRef, tunnel postgres.TunnelWork) (TunnelConnectorState, error) {
	receipt, err := r.run(ctx, parent, tunnel, 2)
	if err != nil {
		return TunnelConnectorState{}, err
	}
	return r.connectors(receipt)
}

func (r signedConnectors) connectors(receipt *agentwire.Receipt) (TunnelConnectorState, error) {
	var result TunnelConnectorState
	if len(receipt.TunnelConnectors) == 0 || len(receipt.TunnelConnectors) > 26 {
		return result, unconfirmedTunnel{}
	}
	for _, item := range receipt.TunnelConnectors {
		if _, err := work.ParseID(item.GetConnectorId()); err != nil {
			return TunnelConnectorState{}, unconfirmedTunnel{}
		}
		connector := TunnelConnector{ID: item.GetConnectorId(), Origin: r.edge.Origin}
		if item.GetCurrent() {
			result.Current = append(result.Current, connector)
		} else {
			result.Previous = append(result.Previous, connector)
		}
	}
	return result, nil
}

func (r signedConnectors) RetirePrevious(ctx context.Context, parent ports.ApprovedStepRef, tunnel postgres.TunnelWork) error {
	_, err := r.run(ctx, parent, tunnel, 3)
	return err
}

func (r signedConnectors) Stop(ctx context.Context, parent ports.ApprovedStepRef, tunnel postgres.TunnelWork) error {
	_, err := r.run(ctx, parent, tunnel, 2)
	return err
}

func (r signedConnectors) run(ctx context.Context, parent ports.ApprovedStepRef, tunnel postgres.TunnelWork, number work.StepNumber) (*agentwire.Receipt, error) {
	existing, err := r.receipt(ctx, parent, number)
	if existing != nil || err != nil {
		return existing, err
	}
	claim, err := r.store.TunnelConnectorClaim(ctx, parent.Fence, number)
	if err != nil || claim.Server != r.edge.Server {
		return nil, errors.Join(err, errcode.TUN001)
	}
	raw, err := r.input(ctx, parent, tunnel, claim)
	if err != nil {
		return nil, err
	}
	return r.deliver(ctx, parent, number, claim, raw)
}

func (r signedConnectors) input(ctx context.Context, parent ports.ApprovedStepRef, tunnel postgres.TunnelWork,
	claim postgres.TunnelConnectorClaim) ([]byte, error) {
	if claim.Retire {
		return agentwire.EncodeTunnelConnector(claim.Tunnel, claim.Group, work.ID{}, work.ID{}, claim.Version,
			work.ID{}, work.Digest{}, nil, true)
	}
	version, payload, err := r.store.TunnelConnectorCredential(ctx, parent.Fence, tunnel)
	if err != nil || version.VersionID != claim.Version || version.SecretID != claim.Secret {
		return nil, errors.Join(err, errcode.TUN001)
	}
	return r.sealedInput(claim, payload)
}

func (r signedConnectors) sealedInput(claim postgres.TunnelConnectorClaim, payload ports.StorageCiphertext) ([]byte, error) {
	key := work.WorkKey{InstallationID: claim.Installation, OrganizationID: claim.Organization,
		OperationID: claim.Operation, TargetID: claim.Target, Step: claim.Step}
	header, err := agentwire.TunnelTokenBinding(key, claim.Agent, claim.Secret, claim.Version, claim.Enrollment, claim.DeliveryKey)
	if err != nil {
		return nil, err
	}
	version := ports.SecretVersionRef{SecretID: claim.Secret, VersionID: claim.Version, Purpose: "connector"}
	scope := model.ScopeRef{InstallationID: claim.Installation, OrganizationID: claim.Organization}
	sealed, err := r.currentKeys().SealConnectorForEdge(scope, version, payload, claim.PublicKey, header)
	if err != nil {
		return nil, err
	}
	return agentwire.EncodeTunnelConnector(claim.Tunnel, claim.Group, claim.Remote, claim.Secret, claim.Version,
		claim.Session, claim.DeliveryKey, sealed, false)
}

func (r signedConnectors) deliver(ctx context.Context, parent ports.ApprovedStepRef, number work.StepNumber,
	claim postgres.TunnelConnectorClaim, raw []byte) (*agentwire.Receipt, error) {
	envelope, err := signer.PrepareTunnelConnector(claim.TunnelConnectorBinding, raw)
	if err != nil {
		return nil, err
	}
	key := parent.Key
	key.Step = number
	if err := r.store.EnsureStep(ctx, key, envelope.Digest(), claim.Target, claim.Agent); err != nil {
		return nil, err
	}
	fence, err := r.store.Acquire(ctx, key)
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = r.store.ResumeEdgeLease(ctx, key, envelope.Digest())
	}
	if errors.Is(err, postgres.ErrAlreadyDone) {
		return r.receipt(ctx, parent, number)
	}
	if err != nil {
		return nil, err
	}
	if err := r.store.PrepareTunnelConnector(ctx, fence, claim, raw); err != nil {
		return nil, err
	}
	signed, err := r.signer.SignTunnelConnector(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	if err != nil {
		return nil, err
	}
	var wire agentwire.SignedEnvelope
	if agentwire.Decode(ports.WirePayload(signed).Bytes(), &wire) != nil || wire.GetExpiresAt().CheckValid() != nil {
		return nil, unconfirmedTunnel{}
	}
	if err := publishEdgeWork(ctx, wire.ExpiresAt.AsTime(), signed, r.publish); err != nil {
		return nil, unconfirmedTunnel{}
	}
	deadline, cancel := context.WithDeadline(ctx, wire.ExpiresAt.AsTime().Add(2*time.Second))
	defer cancel()
	return r.wait(deadline, parent, number)
}

func (r signedConnectors) wait(ctx context.Context, parent ports.ApprovedStepRef, step work.StepNumber) (*agentwire.Receipt, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		receipt, err := r.receipt(ctx, parent, step)
		if receipt != nil || err != nil {
			return receipt, err
		}
		select {
		case <-ctx.Done():
			return nil, unconfirmedTunnel{}
		case <-ticker.C:
		}
	}
}

func (r signedConnectors) receipt(ctx context.Context, parent ports.ApprovedStepRef, step work.StepNumber) (*agentwire.Receipt, error) {
	body, signature, err := r.store.TunnelConnectorReceipt(ctx, parent.Fence, step)
	if err != nil || len(body) == 0 {
		return nil, err
	}
	receipt, err := agentwire.DecodeCommittedReceipt(body, signature)
	if err != nil || receipt.ReceiptPhase != agentwire.Completed {
		return nil, unconfirmedTunnel{}
	}
	return receipt, nil
}
