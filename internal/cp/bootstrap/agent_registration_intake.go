package bootstrap

import (
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (a *agentAuthority) configureRegistry(keyFile string, endpoint cpipc.Endpoint) error {
	if a.replacement == nil {
		return nil
	}
	registration := agentRegistryStore{authority: *a}
	if keyFile != "" {
		lookup, err := cpipc.NewEnrollmentLookup(endpoint)
		if err != nil {
			return err
		}
		registration.locate = lookup.Locate
		key, err := readOwnedSeed(keyFile)
		if err != nil {
			return err
		}
		defer clear(key[:])
		registration.tokens, err = signer.NewEnrollmentTokens(clock.Real{}, key)
		if err != nil {
			return err
		}
	}
	registry, err := a.replacement.Registry(registration, registration)
	if err == nil {
		a.registry, a.registration = registry, &registration
	}
	return err
}

// enrollmentEnd is how an enrollment call's failure crosses the IPC: a
// refusal the signer decided as cpipc.ErrDenied, any other failure (a store
// error, a deadline) as one without a decision, which the gateway answers as
// unavailable so the node polls again.
func enrollmentEnd(err error) error {
	if err != nil && signerRefusal(err) {
		return cpipc.ErrDenied
	}
	return err
}

func (a agentAuthority) Enroll(ctx context.Context, req *agentwire.EnrollRequest) (_ *agentwire.EnrollResponse, err error) {
	defer func() { err = enrollmentEnd(err) }()
	if a.registry == nil {
		return nil, cpipc.ErrDenied
	}
	switch {
	case req.GetPoll() != nil:
		result, err := a.pollEnrollment(ctx, req.GetPoll())
		return &agentwire.EnrollResponse{Result: result}, err
	case req.GetSealingKeyBegin() != nil:
		challenge, err := a.beginEnrollment(ctx, req.GetSealingKeyBegin())
		return &agentwire.EnrollResponse{SealingKeyChallenge: challenge}, err
	case req.GetEnrollment() != nil:
		result, err := a.acceptEnrollment(ctx, req.GetEnrollment())
		return &agentwire.EnrollResponse{Result: result}, err
	default:
		return nil, cpipc.ErrDenied
	}
}

func (a agentAuthority) pollEnrollment(ctx context.Context, req *agentwire.EnrollmentPoll) (*agentwire.EnrollmentResult, error) {
	if a.registry == nil {
		return nil, cpipc.ErrDenied
	}
	body, err := agentwire.Encode(req)
	if err != nil {
		return nil, err
	}
	status, err := a.registry.PollEnrollment(ctx, ports.SignedReport(ports.NewWirePayload(body)))
	if err != nil {
		return nil, err
	}
	result := &agentwire.EnrollmentResult{TrustGeneration: uint64(status.TrustGeneration)}
	switch status.Phase {
	case signer.EnrollmentPending:
		result.State = agentwire.EnrollmentPending
	case signer.EnrollmentIssued:
		result, err = enrollmentCertificate(status.AgentID, status.EnrollmentGeneration, status.TrustGeneration, status.DeliveryKeyID, status.Certificate)
		if err != nil {
			return nil, err
		}
	case signer.EnrollmentDenied:
		result.State = agentwire.EnrollmentDenied
	case signer.EnrollmentExpired:
		result.State = agentwire.EnrollmentExpired
	default:
		return nil, cpipc.ErrDenied
	}
	result.EnrollmentId, result.PollChallenge = status.EnrollmentID.String(), status.PollChallenge[:]
	result.RequestExpiresAt = agentwire.Timestamp(status.ExpiresAt)
	return result, nil
}

func (a agentAuthority) beginEnrollment(ctx context.Context, req *agentwire.EnrollmentChallengeRequest) (*agentwire.SealingKeyChallenge, error) {
	if len(req.EnrollmentToken) > 128 || req.InstallationId != a.installation.String() {
		return nil, cpipc.ErrDenied
	}
	token := secretvalue.New(req.EnrollmentToken)
	key, err := a.registration.LocateEnrollment(ctx, token)
	if err != nil {
		return nil, err
	}
	var scope trust.EnrollmentScope
	err = a.registration.InRegistration(ctx, signer.RegistrationLookup{OrganizationID: key.OrganizationID, EnrollmentID: key.EnrollmentID}, func(ctx context.Context, tx signer.RegistrationTx) error {
		row, err := tx.Token(ctx)
		scope = row.Scope
		return err
	})
	if err != nil {
		return nil, err
	}
	if scope.OrganizationID.String() != req.OrgId || scope.TargetID.String() != req.TargetId {
		return nil, cpipc.ErrDenied
	}
	challenge, err := a.registry.BeginEnrollment(ctx, signer.Enrollment{Scope: scope, Token: token, CSR: req.CsrDer})
	if err != nil {
		return nil, err
	}
	return &agentwire.SealingKeyChallenge{
		ChallengeId: challenge.ID.String(), Nonce: challenge.Nonce[:], ExpiresAt: agentwire.Timestamp(challenge.ExpiresAt),
		EphemeralPublicKey: challenge.EphemeralPublicKey[:],
	}, nil
}

func (a agentAuthority) acceptEnrollment(ctx context.Context, req *agentwire.EnrollmentRequest) (*agentwire.EnrollmentResult, error) {
	kind, role := enrollmentTarget(req)
	if len(req.EnrollmentToken) > 128 || req.InstallationId != a.installation.String() || kind == 0 {
		return nil, cpipc.ErrDenied
	}
	org, orgErr := work.ParseID(req.OrgId)
	target, targetErr := work.ParseID(req.TargetId)
	challenge, proof, err := replacementProof(req.SealingChallengeId, req.DeliveryPublicKey, req.DeliveryKeyId,
		req.DeliveryKeyProof, req.DeliveryIdentitySignature)
	if orgErr != nil || targetErr != nil || err != nil {
		return nil, cpipc.ErrDenied
	}
	receipt, err := a.registry.AcceptEnrollment(ctx, signer.Enrollment{
		Scope: trust.EnrollmentScope{
			Target: trust.Target{InstallationID: a.installation, OrganizationID: org, TargetID: target, Kind: kind},
			Roles:  []work.AgentRole{role}, TrustGeneration: work.Generation(req.TrustGeneration),
		},
		Token: secretvalue.New(req.EnrollmentToken), CSR: req.CsrDer,
	}, challenge, proof)
	if err != nil {
		return nil, err
	}
	return &agentwire.EnrollmentResult{
		EnrollmentId: receipt.EnrollmentID.String(), State: agentwire.EnrollmentPending,
		PollChallenge: receipt.PollChallenge[:], RequestExpiresAt: agentwire.Timestamp(receipt.ExpiresAt),
		TrustGeneration: req.TrustGeneration, DeliveryKeyId: proof.KeyID[:],
	}, nil
}

// enrollmentTarget is the target kind and the one agent role that a first enrollment asks for. A server
// enrolls its workload, edge or builder agent, and a cluster its connector (D-028).
func enrollmentTarget(req *agentwire.EnrollmentRequest) (trust.TargetKind, work.AgentRole) {
	server := req.GetTargetKind() == agentwire.ServerTarget
	switch roles := req.GetRoles(); {
	case server && slices.Equal(roles, []agentwire.AgentRole{agentwire.WorkloadRole}):
		return trust.Server, work.RoleWorkload
	case server && slices.Equal(roles, []agentwire.AgentRole{agentwire.EdgeRole}):
		return trust.Server, work.RoleEdge
	case server && slices.Equal(roles, []agentwire.AgentRole{agentwire.BuilderRole}):
		return trust.Server, work.RoleBuilder
	case req.GetTargetKind() == agentwire.ClusterTarget && slices.Equal(roles, []agentwire.AgentRole{agentwire.ClusterConnector}):
		return trust.Cluster, work.RoleClusterConnector
	default:
		return 0, 0
	}
}
