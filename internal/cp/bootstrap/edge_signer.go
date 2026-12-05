package bootstrap

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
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
	kubernetes, err := s.Store.KubernetesRouteStep(ctx, s.Installation, step)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if kubernetes {
		envelope, err := s.Store.SignKubernetesRouteWork(ctx, s.Installation, step, s.Key.PublicKey(),
			agentwire.EncodeKubernetesRouteWork, s.checkKubernetesRoute, s.sign)
		if errors.Is(err, errcode.AGENT003) || errors.Is(err, errcode.ROUTE002) || errors.Is(err, errcode.RUN002) || errors.Is(err, errcode.RUN001) {
			return ports.SignedEnvelope{}, errors.Join(cpipc.ErrDenied, err)
		}
		return envelope, err
	}
	evidence := workEvidenceStore{installation: s.Installation}
	envelope, err := s.Store.SignEdgeWork(ctx, s.Installation, step, s.Key.PublicKey(), agentwire.BindApprovedRouteBackends, verifyDirectRouteBackend, evidence.directRouteBaseline, s.sign)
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

// checkKubernetesRoute verifies what the database rows cannot prove alone: the
// connector session tested this exact Gateway binding, and the placement's
// first binding finished. The second is a completed SHIFT report that a key
// the signer certified for the connector verifies (12 382).
func (s EdgeSigner) checkKubernetesRoute(ctx context.Context, tx *postgres.SigningStepTx, e postgres.KubernetesRouteEvidence) error {
	b := e.Binding
	want := agentwire.GatewayBindingCapability(e.Key.OrganizationID, e.Target, b.Input.Namespace, b.Input.GatewayNamespace,
		b.Input.GatewayName, b.Input.GatewayListener)
	if want == "" || e.Capability != want {
		return fmt.Errorf("%w: the connector session did not test the signed Gateway binding", errcode.RUN002)
	}
	if b.Input.Remove {
		return nil
	}
	key := e.Key
	step := postgres.KubernetesStepEvidence{
		ManagedStepEvidence: postgres.ManagedStepEvidence{
			Project: b.Project, Environment: b.Environment, Application: b.Application, Resource: b.Input.Placement,
			Service: b.Input.Placement, Target: e.Target, Agent: e.Agent, Enrollment: e.Enrollment, Fence: math.MaxInt64,
			Lease: ports.LeaseFence{Key: key},
		},
		Namespace: b.Input.Namespace,
	}
	history := connectorHistory{ctx: ctx, ledger: tx, installation: s.Installation, step: step,
		keys: map[connectorSigner][][ed25519.PublicKeySize]byte{}}
	bound, err := history.firstBinding()
	if err != nil {
		return err
	}
	if !bound {
		return fmt.Errorf("%w: the placement has no verified first binding", errcode.RUN002)
	}
	return nil
}
