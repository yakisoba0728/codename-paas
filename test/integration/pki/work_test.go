package pki_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type workFixture struct {
	service  *signer.Service
	store    *workStore
	ref      ports.ApprovedStepRef
	key      *countingKey
	identity ed25519.PrivateKey
}

type countingKey struct {
	*signing.Ed25519
	calls int
}

func (k *countingKey) Sign(input []byte) ([]byte, error) {
	k.calls++
	return k.Ed25519.Sign(input)
}

func newWorkFixture(t *testing.T) *workFixture {
	t.Helper()
	f := newRegistryFixture(t)
	f.issue(t)
	node := f.store.state.node
	s := model.ScopeRef{InstallationID: node.InstallationID, OrganizationID: node.OrganizationID, ProjectID: identifier(10), EnvironmentID: identifier(11)}
	subject, err := model.NewSubject(ports.SubjectID(identifier(12)), model.SubjectHuman)
	requireNoError(t, err)
	approval := newWorkApproval(s, subject)
	resource := work.ResourceRef{ID: approval.ResourceID, Generation: 5, Fence: 6}
	lease := ports.LeaseFence{
		Key:   ports.StepKey{OrganizationID: s.OrganizationID, OperationID: approval.Operation.Operation.ID, HolderID: identifier(17), Step: approval.Step, TrustGeneration: 4},
		Token: 10, Attempt: 1, ExpiresAt: startTime.Add(time.Minute),
	}
	seed := [32]byte{12}
	rawKey, err := signing.NewEd25519(seed[:])
	requireNoError(t, err)
	key := &countingKey{Ed25519: rawKey}
	store := &workStore{
		auth: signer.WorkAuthority{
			Installation: f.store.state.state, Approval: approval,
			Principal: signer.CurrentPrincipal{Writer: trust.API, Subject: subject, Scope: s, PolicyGeneration: 2,
				CredentialID: approval.CredentialID, Allowed: true, ExpiresAt: startTime.Add(time.Minute)},
			Effect:   signer.DesiredEffect{Writer: trust.API, Scope: s, ScopeKind: work.ScopeEnvironment, Resource: resource, Role: work.RoleWorkload, GroupID: approval.AssignmentGroup},
			Bindings: []signer.TargetBinding{{Writer: trust.API, IdentityWriter: trust.Signer, GroupID: approval.AssignmentGroup, Scope: s, Node: node}},
			Key: signer.KeyRecord{Writer: trust.Signer, ID: "current", InstallationID: node.InstallationID,
				Generation: 4, Public: key.PublicKey(), NotBefore: startTime, ExpiresAt: startTime.Add(time.Hour)},
		},
		proposal: signer.Proposal{Lease: lease, TargetID: node.TargetID, AgentID: node.AgentID, Resource: resource,
			PolicyGeneration: 2, EnrollmentGeneration: node.EnrollmentGeneration, CertificateFingerprint: node.Current.Fingerprint},
	}
	service, err := signer.New(store, key, f.clock)
	requireNoError(t, err)
	fixture := &workFixture{service: service, store: store, ref: ports.ApprovedStepRef{Key: lease.Key, Fence: lease}, key: key, identity: f.identity}
	fixture.setInput(t, work.ActionSetReplicas, &agentv1.WorkInput{
		Action: &agentv1.WorkInput_SetReplicas{SetReplicas: &agentv1.SetReplicas{Replicas: 2}},
	})
	return fixture
}

func newWorkApproval(scope model.ScopeRef, subject ports.Principal) signer.WorkApproval {
	digest := sha256.Sum256([]byte("approved plan"))
	planID := ports.PlanID(identifier(13))
	return signer.WorkApproval{
		Writer: trust.API, Origin: signer.Managed, AssignmentGroup: identifier(14), ResourceID: identifier(15), CredentialID: identifier(16), Step: 2,
		Operation: ports.AuthorizedOperation{
			Operation: ports.Operation{ID: ports.OperationID(identifier(20)), Scope: scope, Action: "apply", PlanID: planID,
				Status: model.PhaseChange{Phase: model.OperationQueued}},
			Authorization: ports.OperationAuthorization{Subject: subject, Scope: scope, Action: "apply", PolicyGeneration: 2, PlanDigest: digest},
		},
		Plan: ports.ChangePlan{ID: planID, Action: "apply", Scope: scope, Digest: digest, Subject: subject.ID(), Phase: model.PlanApplied},
	}
}

func (f *workFixture) setInput(t *testing.T, action work.ActionKind, input *agentv1.WorkInput) {
	t.Helper()
	canonical, err := workcodec.Canonical(input)
	requireNoError(t, err)
	digest, err := workcodec.InputDigest(input)
	requireNoError(t, err)
	a, p := &f.store.auth, &f.store.proposal
	a.Approval.RuntimeAction, a.Approval.InputDigest = action, digest
	a.Effect.CanonicalInput = ports.NewWirePayload(canonical)
	p.CanonicalInput = a.Effect.CanonicalInput
	scope, node, resource := a.Effect.Scope, a.Bindings[0].Node, a.Effect.Resource
	workDigest, err := workcodec.WorkDigest(&agentv1.SignedEnvelope{
		InstallationId: scope.InstallationID.String(), OrgId: scope.OrganizationID.String(), ProjectId: scope.ProjectID.String(), EnvironmentId: scope.EnvironmentID.String(),
		AgentId: node.AgentID.String(), TargetKind: agentv1.TargetKind(node.Kind), TargetId: node.TargetID.String(),
		Role: agentv1.AgentRole(a.Effect.Role), Action: agentv1.Action(action), Scope: agentv1.WorkScope(a.Effect.ScopeKind),
		OperationId: work.ID(f.ref.Key.OperationID).String(), Step: uint32(f.ref.Key.Step), ResourceGeneration: uint64(resource.Generation),
		ResourceId: resource.ID.String(), Input: input,
	})
	requireNoError(t, err)
	p.Lease.WorkDigest = workDigest
	f.ref.Fence = p.Lease
}

func TestSignerRecomputesApprovalAndTarget(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*workFixture)
	}{
		{"worker approval", func(f *workFixture) { f.store.auth.Approval.Writer = 99 }},
		{"worker desired state", func(f *workFixture) { f.store.auth.Effect.Writer = 99 }},
		{"worker identity row", func(f *workFixture) { f.store.auth.Bindings[0].IdentityWriter = 99 }},
		{"digest mismatch", func(f *workFixture) { f.store.auth.Approval.Plan.Digest[0] ^= 1 }},
		{"principal revoked after acceptance", func(f *workFixture) { f.store.auth.Principal.Revoked = true }},
		{"worker principal status", func(f *workFixture) { f.store.auth.Principal.Writer = 99 }},
		{"other credential", func(f *workFixture) { f.store.auth.Principal.CredentialID = identifier(53) }},
		{"old policy", func(f *workFixture) { f.store.proposal.PolicyGeneration-- }},
		{"expired lease", func(f *workFixture) {
			f.store.proposal.Lease.ExpiresAt = startTime
			f.ref.Fence = f.store.proposal.Lease
		}},
		{"other group", func(f *workFixture) { f.store.auth.Bindings[0].GroupID = identifier(54) }},
		{"other environment", func(f *workFixture) { f.store.auth.Bindings[0].Scope.EnvironmentID = identifier(55) }},
		{"other agent", func(f *workFixture) { f.store.proposal.AgentID = identifier(56) }},
		{"other target", func(f *workFixture) { f.store.proposal.TargetID = identifier(57) }},
		{"unapproved role", func(f *workFixture) { f.store.auth.Effect.Role = work.RoleEdge }},
		{"worker target row", func(f *workFixture) { f.store.auth.Bindings[0].Writer = 99 }},
		{"worker input", func(f *workFixture) { f.store.proposal.CanonicalInput = ports.NewWirePayload([]byte{1}) }},
		{"stale resource", func(f *workFixture) { f.store.proposal.Resource.Generation-- }},
		{"stale trust", func(f *workFixture) { f.store.auth.Installation.Generation++ }},
		{"stale enrollment", func(f *workFixture) { f.store.proposal.EnrollmentGeneration++ }},
		{"old certificate", func(f *workFixture) { f.store.proposal.CertificateFingerprint[0] ^= 1 }},
		{"revoked signer key", func(f *workFixture) { f.store.auth.Key.Revoked = true }},
		{"old signer key", func(f *workFixture) { f.store.auth.Key.Public[0] ^= 1 }},
		{"revoked node", func(f *workFixture) { f.store.auth.Bindings[0].Node.Revoked = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newWorkFixture(t)
			tc.mutate(f)
			_, err := f.service.SignApprovedStep(t.Context(), f.ref)
			requireDenied(t, err)
			if f.store.writes != 0 || f.key.calls != 0 {
				t.Fatal("signature made without authority")
			}
		})
	}
}

func (f *workFixture) sign(t *testing.T) *agentv1.SignedEnvelope {
	t.Helper()
	result, err := f.service.SignApprovedStep(t.Context(), f.ref)
	requireNoError(t, err)
	var envelope agentv1.SignedEnvelope
	requireNoError(t, workcodec.Decode(ports.WirePayload(result).Bytes(), &envelope))
	requireNoError(t, workcodec.CheckEnvelopeDigests(&envelope))
	body, err := workcodec.SigningInput(&envelope)
	requireNoError(t, err)
	if !signing.Verify(f.key.PublicKey(), body, envelope.Signature) {
		t.Fatal("invalid envelope signature")
	}
	return &envelope
}

func TestSignerRejectsNewEffectsDuringCancellation(t *testing.T) {
	fixture := newWorkFixture(t)
	fixture.store.auth.Approval.Operation.Operation.Status.Phase = model.OperationCancelling
	if _, err := fixture.service.SignApprovedStep(t.Context(), fixture.ref); !errors.Is(err, trust.ErrDenied) {
		t.Fatalf("취소 중 서명 거부 오류: %v", err)
	}
}

func TestSignerPublicationReplayAndHistoryHold(t *testing.T) {
	f := newWorkFixture(t)
	f.store.commitError = errCommit
	uncommitted, err := f.service.SignApprovedStep(t.Context(), f.ref)
	if !errors.Is(err, errCommit) || len(ports.WirePayload(uncommitted).Bytes()) != 0 || f.store.writes != 0 {
		t.Fatal("uncommitted envelope escaped")
	}
	f.store.commitError = nil
	first := f.sign(t)
	replayed := f.sign(t)
	if !bytes.Equal(first.Signature, replayed.Signature) || f.store.writes != 1 || f.key.calls != 2 {
		t.Fatal("same lease was signed more than once")
	}
	f.store.auth.Installation.Held = true
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	if !errors.Is(err, trust.ErrHistoryRegressed) {
		t.Fatalf("expected installation hold, got %v", err)
	}
	f.store.auth.Installation.Held = false
	f.store.auth.Principal.Revoked = true
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
}

func TestSignerRetriesOnlyWithVerifiedNodeReceipt(t *testing.T) {
	f := newWorkFixture(t)
	first := f.sign(t)
	f.store.proposal.Lease.Attempt++
	f.store.proposal.Lease.Token++
	f.ref.Fence = f.store.proposal.Lease
	_, err := f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
	node := f.store.auth.Bindings[0].Node
	session := signer.ReportSession{
		Writer: trust.Signer, TargetID: node.TargetID, Challenge: ports.SessionChallenge{1}, KeyID: "node",
		Ref: ports.AgentSessionRef{SessionID: identifier(30), AgentID: node.AgentID,
			TrustGeneration: node.TrustGeneration, EnrollmentGeneration: node.EnrollmentGeneration},
	}
	receipt := &agentv1.WorkReceipt{
		OperationId: first.OperationId, Step: first.Step, Sequence: first.Sequence, WorkDigest: first.WorkDigest,
		AgentId: first.AgentId, TargetId: first.TargetId, TrustGeneration: first.TrustGeneration,
		EnrollmentGeneration: first.EnrollmentGeneration, LeaseFence: first.LeaseFence, ResourceGeneration: first.ResourceGeneration,
		ResourceFence: first.ResourceFence, Attempt: first.Attempt, ReceiptPhase: agentv1.ReceiptPhase_RECEIPT_PHASE_REJECTED,
		ReportProof: &agentv1.ReportProof{AgentId: first.AgentId, SessionId: session.Ref.SessionID.String(),
			KeyId: session.KeyID, ReportSequence: 1, SessionChallenge: session.Challenge[:]},
	}
	f.store.attempts.ReportSession = session
	f.store.attempts.Receipt = signedReceipt(t, receipt, ed25519.NewKeyFromSeed(make([]byte, 32)))
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
	f.store.attempts.Receipt = signedReceipt(t, receipt, f.identity)
	f.store.attempts.ReportSession.Writer = 99
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
	f.store.attempts.ReportSession = session
	accepted := workcodec.Clone(receipt)
	accepted.ReceiptPhase = agentv1.ReceiptPhase_RECEIPT_PHASE_ACCEPTED
	f.store.attempts.Receipt = signedReceipt(t, accepted, f.identity)
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)

	f.store.attempts.Receipt = signedReceipt(t, receipt, f.identity)
	f.store.proposal.Lease.Token--
	f.ref.Fence = f.store.proposal.Lease
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
	f.store.proposal.Lease.Token++
	f.ref.Fence = f.store.proposal.Lease

	second := f.sign(t)
	if second.Attempt != 2 || !bytes.Equal(second.WorkDigest, first.WorkDigest) || f.key.calls != 2 {
		t.Fatal("retry violated its signed intent")
	}
}

func signedReceipt(t *testing.T, receipt *agentv1.WorkReceipt, key ed25519.PrivateKey) ports.SignedReport {
	t.Helper()
	body, err := workcodec.SigningInput(receipt)
	requireNoError(t, err)
	receipt.ReportProof.Signature = ed25519.Sign(key, body)
	canonical, err := workcodec.Canonical(receipt)
	requireNoError(t, err)
	return ports.SignedReport(ports.NewWirePayload(canonical))
}

func TestSecretDeliveryRejectsRetiredKey(t *testing.T) {
	f := newWorkFixture(t)
	authority := &f.store.auth
	node := &authority.Bindings[0].Node
	step, ok := work.DockerSecretStep(f.ref.Key.Step, 0)
	if !ok {
		t.Fatal("Docker secret delivery step is invalid")
	}
	f.ref.Key.Step = step
	f.store.proposal.Lease.Key = f.ref.Key
	authority.Approval.Step = step
	authority.Approval.Operation.Operation.Action = "planAppDeploy"
	authority.Approval.Operation.Authorization.Action = "planAppDeploy"
	authority.Approval.Plan.Action = "planAppDeploy"

	key := node.SealingKeyID
	ref := work.RuntimeSecret{Key: "TOKEN", Version: identifier(32)}
	raw, err := workcodec.EncodeDockerSecretDelivery(node.TargetID, ref, workcodec.BuildDeliveryInput{
		Secret: identifier(33), Version: ref.Version, KeyID: key, Sealed: []byte("sealed fixture"),
	})
	requireNoError(t, err)
	input, err := workcodec.DecodeEnvelopeInput(raw)
	requireNoError(t, err)
	f.setInput(t, work.ActionDeliverSecret, input)
	first := f.sign(t)
	_, err = workcodec.BindDockerSecretDelivery(first)
	requireNoError(t, err)

	node.SealingKeyID[0] ^= 1
	_, err = f.service.SignApprovedStep(t.Context(), f.ref)
	requireDenied(t, err)
	if f.key.calls != 1 || !bytes.Equal(first.GetInput().GetDeliverSecret().GetDeliveryKeyId(), key[:]) {
		t.Fatal("signer authorized a retired sealing key")
	}
}

func TestSignerCredentialExpiryPolicy(t *testing.T) {
	t.Run("missing expiry is denied", func(t *testing.T) {
		f := newWorkFixture(t)
		f.store.auth.Principal.ExpiresAt = time.Time{}
		_, err := f.service.SignApprovedStep(t.Context(), f.ref)
		requireDenied(t, err)
		if f.key.calls != 0 {
			t.Fatal("signature made with no credential expiry policy")
		}
	})
	t.Run("current credential expiry bounds the envelope", func(t *testing.T) {
		f := newWorkFixture(t)
		expiry := startTime.Add(time.Second)
		f.store.auth.Principal.ExpiresAt = expiry
		if got := f.sign(t).GetExpiresAt().AsTime(); !got.Equal(expiry) {
			t.Fatalf("envelope expires at %v, want %v", got, expiry)
		}
	})
	t.Run("accepted credential expiry does not bound the envelope", func(t *testing.T) {
		f := newWorkFixture(t)
		f.store.auth.Principal.ExpiryCheckedAtAcceptance = true
		f.store.auth.Principal.ExpiresAt = startTime.Add(-time.Second)
		if got := f.sign(t).GetExpiresAt().AsTime(); !got.After(startTime) {
			t.Fatalf("envelope expires at %v, want after %v", got, startTime)
		}
	})
}
