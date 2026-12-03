package pki_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errCommit = errors.New("test commit failed")

type tokenLocator struct {
	store  *registrationStore
	tokens *signer.EnrollmentTokens
}

func (l tokenLocator) LocateEnrollment(_ context.Context, credential secretvalue.Value) (ports.EnrollmentKey, error) {
	mac, err := l.tokens.LookupMAC(credential)
	if err != nil {
		return ports.EnrollmentKey{}, err
	}
	l.store.mu.Lock()
	defer l.store.mu.Unlock()
	if mac != l.store.state.mac {
		return ports.EnrollmentKey{}, trust.ErrDenied
	}
	token := l.store.state.token
	return ports.EnrollmentKey{OrganizationID: token.Scope.OrganizationID, EnrollmentID: token.EnrollmentID}, nil
}

type registrationStore struct {
	mu          sync.Mutex
	commitError error
	state       registrationTx
}

type registrationTx struct {
	lookup           signer.RegistrationLookup
	state            trust.InstallState
	mac              work.Digest
	token            trust.Token
	request          trust.Request
	approval         trust.Approval
	returnApproval   trust.Approval
	rotationApproval trust.RotationApproval
	renewalEvents    []signer.RenewalEvent
	node             trust.Identity
	session          signer.ReportSession
	challenges       map[work.ID]signer.Challenge
	seals            map[work.Digest]bool
}

func (s *registrationStore) InRegistration(ctx context.Context, lookup signer.RegistrationLookup, run func(context.Context, signer.RegistrationTx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := s.state
	tx.lookup = lookup
	tx.challenges = maps.Clone(tx.challenges)
	tx.seals = maps.Clone(tx.seals)
	if err := run(ctx, &tx); err != nil {
		return err
	}
	if s.commitError != nil {
		return s.commitError
	}
	s.state = tx
	return nil
}

func (t *registrationTx) Installation(context.Context) (trust.InstallState, error) {
	return t.state, nil
}

func (t *registrationTx) Token(context.Context) (trust.Token, error) {
	if t.lookup.EnrollmentID != t.token.EnrollmentID {
		return trust.Token{}, trust.ErrDenied
	}
	return t.token, nil
}

func (t *registrationTx) ApprovedRequest(context.Context) (trust.Approval, trust.Request, error) {
	return t.approval, t.request, nil
}

func (t *registrationTx) ApprovedReturn(_ context.Context, ref ports.EnrollmentRef) (trust.Approval, error) {
	if t.returnApproval.OperationID != ref.OperationID || t.returnApproval.AgentID != ref.NodeID {
		return trust.Approval{}, trust.ErrDenied
	}
	return t.returnApproval, nil
}

func (t *registrationTx) ApprovedRotation(_ context.Context, slot work.ID) (trust.RotationApproval, error) {
	if t.rotationApproval.SlotID != slot {
		return trust.RotationApproval{}, trust.ErrDenied
	}
	return t.rotationApproval, nil
}

func (t *registrationTx) Identity(context.Context) (trust.Writer, trust.Identity, error) {
	return trust.Signer, t.node, nil
}

func (t *registrationTx) CurrentReportSession(context.Context) (signer.ReportSession, error) {
	return t.session, nil
}

func (t *registrationTx) EnrollmentStatus(context.Context) (trust.Request, signer.EnrollmentStatus, error) {
	if t.lookup.EnrollmentID != t.request.ID {
		return trust.Request{}, signer.EnrollmentStatus{}, trust.ErrDenied
	}
	status := signer.EnrollmentStatus{Phase: signer.EnrollmentPending}
	if t.node.AgentID != (work.ID{}) {
		status = signer.EnrollmentStatus{
			Phase: signer.EnrollmentIssued, AgentID: t.node.AgentID, Certificate: t.node.Current.Certificate,
			EnrollmentGeneration: t.node.EnrollmentGeneration, TrustGeneration: t.node.TrustGeneration,
			DeliveryKeyID: t.node.SealingKeyID,
		}
	}
	return t.request, status, nil
}

func (t *registrationTx) Challenge(_ context.Context, id work.ID) (signer.Challenge, error) {
	return t.challenges[id], nil
}

func (t *registrationTx) PutChallenge(_ context.Context, value signer.Challenge) error {
	t.challenges[value.ID] = value
	return nil
}

func (t *registrationTx) SealingKeyUsed(_ context.Context, key work.Digest) (bool, error) {
	return t.seals[key], nil
}

func (t *registrationTx) AcceptEnrollment(ctx context.Context, request trust.Request, challenge work.ID) error {
	if t.token.Used {
		return trust.ErrDenied
	}
	if err := t.consumeChallenge(ctx, challenge); err != nil {
		return err
	}
	t.token.Used = true
	t.request = request
	return nil
}

func (t *registrationTx) SaveIdentity(ctx context.Context, node trust.Identity, seal *trust.Seal, result *signer.ReplacementResult) error {
	if t.lookup.Approval.NodeID != (work.ID{}) {
		if t.node.AgentID != (work.ID{}) {
			return trust.ErrDenied
		}
		t.approval.Revoked = true
	}
	if result != nil {
		if err := t.finishReplacement(ctx, *result); err != nil {
			return err
		}
	}
	if seal != nil {
		if t.seals[seal.ID] {
			return trust.ErrDenied
		}
		t.seals[seal.ID] = true
	}
	t.node = node
	return nil
}

func (t *registrationTx) RecordRenewal(_ context.Context, node trust.Identity, event signer.RenewalEvent) error {
	t.node = node
	t.renewalEvents = append(slices.Clone(t.renewalEvents), event)
	return nil
}

func (t *registrationTx) finishReplacement(ctx context.Context, result signer.ReplacementResult) error {
	if err := t.consumeChallenge(ctx, result.ChallengeID); err != nil {
		return err
	}
	challenge := t.challenges[result.ChallengeID]
	if challenge.RotationSlot != (work.ID{}) {
		if t.rotationApproval.SlotID != challenge.RotationSlot || t.rotationApproval.Consumed ||
			t.rotationApproval.MFA.ChallengeID != challenge.RotationMFA {
			return trust.ErrDenied
		}
		t.rotationApproval.Consumed = true
	} else {
		if t.returnApproval.Revoked || t.returnApproval.OperationID != result.ReturnApproval.OperationID {
			return trust.ErrDenied
		}
		t.returnApproval.Revoked = true
	}
	result.Certificate.ChainDER = slices.Clone(result.Certificate.ChainDER)
	challenge.Replacement = result
	t.challenges[challenge.ID] = challenge
	return nil
}

func (t *registrationTx) consumeChallenge(_ context.Context, id work.ID) error {
	challenge, found := t.challenges[id]
	if !found || challenge.Consumed {
		return trust.ErrDenied
	}
	challenge.Consumed = true
	t.challenges[id] = challenge
	return nil
}

func identifier(n byte) work.ID { return work.ID{15: n} }

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireDenied(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, trust.ErrDenied) {
		t.Fatalf("expected denial, got %v", err)
	}
}
