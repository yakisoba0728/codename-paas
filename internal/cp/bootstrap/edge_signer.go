package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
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
	evidence := workEvidenceStore{installation: s.Installation}
	envelope, err := s.Store.SignEdgeWork(ctx, s.Installation, step, s.Key.PublicKey(), agentwire.BindApprovedRouteBackends, verifyDirectRouteBackend, evidence.approvedRouteBaseline, s.sign)
	if errors.Is(err, errcode.AGENT003) || errors.Is(err, errcode.ROUTE002) || errors.Is(err, errcode.RUN002) {
		return ports.SignedEnvelope{}, errors.Join(cpipc.ErrDenied, err)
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

func verifyDirectRouteBackend(backend postgres.DirectRouteBackend, now time.Time) error {
	if backend.Review.Placed.Port != backend.Port {
		return fmt.Errorf("%w: the signed workload has a different approved port", errcode.RUN002)
	}
	if instance, _ := matchRouteWorkload(backend.Review, backend.Endpoint, now); instance == nil {
		return fmt.Errorf("%w: the signed workload does not confirm the route backend", errcode.RUN002)
	}
	return nil
}
