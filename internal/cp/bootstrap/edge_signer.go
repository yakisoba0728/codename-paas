package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type EdgeSigner struct {
	Store        *postgres.Store
	Installation work.ID
	Key          signer.SigningKey
}

func (s EdgeSigner) SignApprovedStep(ctx context.Context, step ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	if s.Store == nil || s.Key == nil {
		return ports.SignedEnvelope{}, cpipc.ErrConfig
	}
	envelope, err := s.Store.SignEdgeWork(ctx, s.Installation, step, s.Key.PublicKey(), s.sign)
	if errors.Is(err, errcode.AGENT003) || errors.Is(err, errcode.ROUTE002) {
		return ports.SignedEnvelope{}, cpipc.ErrDenied
	}
	return envelope, err
}

func (s EdgeSigner) sign(i postgres.EdgeSigningIntent) (postgres.EdgeSignedIntent, error) {
	edge, err := signer.PrepareEdgeWork(i.Work.Binding, i.Work.CanonicalInput)
	if err != nil {
		return postgres.EdgeSignedIntent{}, err
	}
	envelope, signature, err := edge.Sign(i.Fence, i.IssuedAt, i.ExpiresAt, i.KeyID, i.Nonce, i.Signature, s.Key)
	return postgres.EdgeSignedIntent{Envelope: envelope, Signature: signature}, err
}
