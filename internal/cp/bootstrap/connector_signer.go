package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (s EdgeSigner) SignTunnelConnector(ctx context.Context, step ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	envelope, err := s.Store.SignTunnelConnector(ctx, s.Installation, step, s.Key.PublicKey(), s.signConnector)
	if errors.Is(err, errcode.AGENT003) || errors.Is(err, errcode.TUN001) {
		return ports.SignedEnvelope{}, cpipc.ErrDenied
	}
	return envelope, err
}

func (s EdgeSigner) signConnector(binding ports.TunnelConnectorBinding, remote postgres.ConnectorRemoteAuthority,
	i postgres.EdgeSigningIntent) (postgres.EdgeSignedIntent, error) {
	binding, err := signer.PinTunnelRemote(binding, remote.FirstSigned, i.Work.CanonicalInput, remote.Establish)
	if err != nil {
		return postgres.EdgeSignedIntent{}, err
	}
	envelope, err := signer.PrepareTunnelConnector(binding, i.Work.CanonicalInput)
	if err != nil {
		return postgres.EdgeSignedIntent{}, err
	}
	if binding.Session != (ports.ID{}) {
		i.Fence.WorkDigest = envelope.Digest()
	}
	signed, signature, err := envelope.Sign(i.Fence, i.IssuedAt, i.ExpiresAt, i.KeyID, i.Nonce, i.Signature, s.Key)
	return postgres.EdgeSignedIntent{Envelope: signed, Signature: signature}, err
}

func (s EdgeSigner) SignConnectorReconnect(ctx context.Context, request cpipc.ConnectorReconnect) ([]byte, error) {
	envelope, err := s.Store.SignConnectorReconnect(ctx, s.Installation, request.Organization, request.Group, request.Tunnel,
		request.Input, s.Key.PublicKey(), s.signConnector)
	if errors.Is(err, errcode.AGENT003) || errors.Is(err, errcode.TUN001) {
		return nil, cpipc.ErrDenied
	}
	return ports.WirePayload(envelope).Bytes(), err
}
