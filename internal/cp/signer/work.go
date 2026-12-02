package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const envelopeTTL = 45 * time.Second

type SigningKey interface {
	PublicKey() [32]byte
	Sign([]byte) ([]byte, error)
}

type KeyRecord struct {
	Writer               trust.Writer
	ID                   string
	InstallationID       work.ID
	Generation           work.Generation
	Public               [32]byte
	NotBefore, ExpiresAt time.Time
	Revoked              bool
}

// WorkStore serializes current policy, revocation, resource and lease checks
// with envelope publication. InStep must return an error if commit fails.
type WorkStore interface {
	InStep(context.Context, ports.StepKey, func(context.Context, WorkTx) error) error
}

type WorkTx interface {
	// Authority reads restricted source relations and assigns writer identity using
	// their role grants. Writer identity cannot come from a step, lease or report.
	Authority(context.Context) (WorkAuthority, error)
	Proposal(context.Context) (Proposal, error)
	Attempts(context.Context) (Attempts, error)
	StoreEnvelope(context.Context, ports.SignedEnvelope) error
}

type WorkAuthority struct {
	InstallationOwner work.ID
	Installation      trust.InstallState
	Approval          WorkApproval
	Principal         CurrentPrincipal
	Effect            DesiredEffect
	Bindings          []TargetBinding
	Key               KeyRecord
}

type WorkOrigin uint8

const (
	Managed WorkOrigin = iota + 1
	Controller
	Schedule
	Trigger
)

type WorkApproval struct {
	Origin          WorkOrigin
	SystemEvidence  SystemEvidence
	Writer          trust.Writer
	Operation       ports.AuthorizedOperation
	Plan            ports.ChangePlan
	Step            work.StepNumber
	AssignmentGroup work.ID
	ResourceID      work.ID
	InputDigest     work.Digest
	RuntimeAction   work.ActionKind
	CredentialID    work.ID
}

type SystemEvidence struct {
	Writer                                trust.Writer
	ID                                    work.ID
	Scope                                 model.ScopeRef
	PolicyGeneration                      work.Generation
	InputDigest                           work.Digest
	Disabled                              bool
	SourceConnectionID, RepositoryID, Ref string
}

type CurrentPrincipal struct {
	Writer           trust.Writer
	Subject          ports.Principal
	CredentialID     work.ID
	Scope            model.ScopeRef
	PolicyGeneration work.Generation
	Allowed, Revoked bool
	ExpiresAt        time.Time
}

type DesiredEffect struct {
	Writer         trust.Writer
	GroupID        work.ID
	Scope          model.ScopeRef
	ScopeKind      work.ScopeKind
	Resource       work.ResourceRef
	Role           work.AgentRole
	CanonicalInput ports.WirePayload
}

type TargetBinding struct {
	IdentityWriter trust.Writer
	Writer         trust.Writer
	GroupID        work.ID
	Scope          model.ScopeRef
	Node           trust.Identity
}

type Proposal struct {
	PolicyGeneration, EnrollmentGeneration work.Generation
	CertificateFingerprint                 work.Digest
	Lease                                  ports.LeaseFence
	TargetID, AgentID                      work.ID
	Resource                               work.ResourceRef
	CanonicalInput                         ports.WirePayload
}

type Attempts struct {
	Latest ports.SignedEnvelope
	// Receipt is only a candidate; it gains authority when verified against
	// the prior signed intent, signer-owned session, and current node key.
	Receipt       ports.SignedReport
	ReportSession ReportSession
}

type ReportSession struct {
	Writer    trust.Writer
	Ref       ports.AgentSessionRef
	TargetID  work.ID
	KeyID     string
	Challenge ports.SessionChallenge
}

type Service struct {
	store WorkStore
	key   SigningKey
	clock Clock
}

func New(store WorkStore, key SigningKey, clock Clock) (*Service, error) {
	if store == nil || key == nil || clock == nil || key.PublicKey() == ([32]byte{}) {
		return nil, trust.ErrDenied
	}
	return &Service{store: store, key: key, clock: clock}, nil
}

func (s *Service) SignApprovedStep(ctx context.Context, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	if ref.Fence.Key != ref.Key || ref.Key.OrganizationID == (work.ID{}) ||
		ref.Key.OperationID == (ports.OperationID{}) || ref.Fence.Attempt == 0 || ref.Fence.Token == 0 ||
		ref.Key.HolderID == (work.ID{}) || ref.Fence.WorkDigest == (work.Digest{}) {
		return ports.SignedEnvelope{}, trust.ErrDenied
	}
	var result ports.SignedEnvelope
	err := s.store.InStep(ctx, ref.Key, func(ctx context.Context, tx WorkTx) error {
		var err error
		result, err = s.signStep(ctx, tx, ref)
		return err
	})
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return result, nil
}

func (s *Service) signStep(ctx context.Context, tx WorkTx, ref ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	authority, err := tx.Authority(ctx)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	proposal, err := tx.Proposal(ctx)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	attempts, err := tx.Attempts(ctx)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	now := s.clock.Now()
	envelope, node, err := prepareWork(ref, authority, proposal, now)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if !authority.Key.validAt(node.InstallationID, node.TrustGeneration, now) || authority.Key.Public != s.key.PublicKey() {
		return ports.SignedEnvelope{}, trust.ErrDenied
	}
	existing, err := checkAttempts(envelope, attempts, node, authority.Key.Public, now)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if existing {
		return attempts.Latest, nil
	}
	result, err := s.signEnvelope(envelope)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if err := tx.StoreEnvelope(ctx, result); err != nil {
		return ports.SignedEnvelope{}, err
	}
	return result, nil
}

func (k KeyRecord) validAt(installation work.ID, generation work.Generation, now time.Time) bool {
	return (k.Writer == trust.Signer || k.Writer == trust.Recovery) &&
		k.ID != "" && k.InstallationID == installation && k.Generation == generation &&
		k.Public != ([32]byte{}) && !k.Revoked && !now.Before(k.NotBefore) && now.Before(k.ExpiresAt)
}

func prepareWork(ref ports.ApprovedStepRef, a WorkAuthority, p Proposal, now time.Time) (*agentv1.SignedEnvelope, trust.Identity, error) {
	if err := a.Installation.Check(ref.Key.TrustGeneration); err != nil {
		return nil, trust.Identity{}, err
	}
	if !a.Approval.allows(ref, a.Effect) || !a.Principal.allows(a.Approval, now) ||
		p.PolicyGeneration != a.Principal.PolicyGeneration ||
		p.Lease.Key != ref.Key || p.Lease.Token != ref.Fence.Token || p.Lease.WorkDigest != ref.Fence.WorkDigest ||
		p.Lease.Attempt != ref.Fence.Attempt || !p.Lease.ExpiresAt.Equal(ref.Fence.ExpiresAt) ||
		!now.Before(p.Lease.ExpiresAt) || a.Effect.Resource != p.Resource || p.Resource.Fence == 0 || p.Resource.Generation == 0 {
		return nil, trust.Identity{}, trust.ErrDenied
	}
	node, err := a.recomputeTarget(p, now)
	if err != nil {
		return nil, trust.Identity{}, err
	}
	input, digest, err := approvedInput(a.Approval, a.Effect, p, node)
	if err != nil {
		return nil, trust.Identity{}, err
	}
	env := makeEnvelope(ref, a, node, input, digest, now)
	workDigest, err := workcodec.WorkDigest(env)
	if err != nil || workDigest != ref.Fence.WorkDigest {
		return nil, trust.Identity{}, trust.ErrDenied
	}
	env.WorkDigest = workDigest[:]
	if !env.ExpiresAt.AsTime().After(now) || workcodec.CheckEnvelopeDigests(env) != nil {
		return nil, trust.Identity{}, trust.ErrDenied
	}
	return env, node, nil
}

func (a WorkApproval) allows(ref ports.ApprovedStepRef, effect DesiredEffect) bool {
	op, auth, plan := a.Operation.Operation, a.Operation.Authorization, a.Plan
	return a.Writer == trust.API && effect.Writer == trust.API && op.ID == ref.Key.OperationID &&
		op.Scope.OrganizationID == ref.Key.OrganizationID && a.Step == ref.Key.Step &&
		op.Action != "" && op.Action == auth.Action && op.Action == plan.Action &&
		op.Scope == auth.Scope && op.Scope == plan.Scope && op.Scope == effect.Scope &&
		op.PlanID != (ports.PlanID{}) && op.PlanID == plan.ID && plan.Phase == model.PlanApplied &&
		auth.Subject.Valid() && auth.Subject.ID() == plan.Subject && auth.PlanDigest == plan.Digest &&
		auth.PlanDigest != (work.Digest{}) && auth.PolicyGeneration != 0 &&
		a.AssignmentGroup != (work.ID{}) && a.AssignmentGroup == effect.GroupID &&
		a.ResourceID != (work.ID{}) && a.ResourceID == effect.Resource.ID && a.InputDigest != (work.Digest{}) &&
		a.allowsOrigin()
}

func (a WorkApproval) allowsOrigin() bool {
	auth := a.Operation.Authorization
	evidence := a.SystemEvidence
	system := auth.Subject.Kind() == model.SubjectSystem && evidence.Writer == trust.API && !evidence.Disabled &&
		evidence.ID != (work.ID{}) && evidence.Scope == auth.Scope && evidence.PolicyGeneration == auth.PolicyGeneration &&
		evidence.InputDigest == a.InputDigest
	switch a.Origin {
	case Managed:
		return auth.Subject.Kind() == model.SubjectHuman || auth.Subject.Kind() == model.SubjectAutomation
	case Controller:
		return system && (a.RuntimeAction == work.ActionEnsureRevision || a.RuntimeAction == work.ActionSetReplicas ||
			a.RuntimeAction == work.ActionRetireRevision || a.RuntimeAction == work.ActionEnsureVolume)
	case Schedule:
		return system
	case Trigger:
		return system && a.RuntimeAction == work.ActionRunBuild
	default:
		return false
	}
}

func (p CurrentPrincipal) allows(a WorkApproval, now time.Time) bool {
	auth := a.Operation.Authorization
	if p.Writer != trust.API || !p.Allowed || p.Revoked || p.Subject != auth.Subject ||
		p.Scope != auth.Scope || p.PolicyGeneration != auth.PolicyGeneration ||
		p.CredentialID != a.CredentialID {
		return false
	}
	if p.Subject.Kind() == model.SubjectSystem {
		return p.CredentialID == (work.ID{})
	}
	return p.CredentialID != (work.ID{}) && now.Before(p.ExpiresAt)
}

func (a WorkAuthority) recomputeTarget(p Proposal, now time.Time) (trust.Identity, error) {
	scope := a.Effect.Scope
	if a.Effect.ScopeKind == work.ScopeInstallation && scope.OrganizationID != a.InstallationOwner {
		return trust.Identity{}, trust.ErrDenied
	}
	if a.Effect.Role < work.RoleWorkload || a.Effect.Role > work.RoleClusterConnector {
		return trust.Identity{}, trust.ErrDenied
	}
	var selected trust.Identity
	for _, b := range a.Bindings {
		node := b.Node
		if b.Writer != trust.API || !b.IdentityWriter.Trusted() || b.GroupID != a.Effect.GroupID || b.Scope != scope ||
			node.InstallationID != scope.InstallationID || node.OrganizationID != scope.OrganizationID ||
			!node.Active(a.Installation.Generation) || !slices.Contains(node.Roles, a.Effect.Role) ||
			!node.CurrentValidAt(now) || node.Current.Fingerprint != p.CertificateFingerprint ||
			node.EnrollmentGeneration != p.EnrollmentGeneration {
			continue
		}
		if node.TargetID == p.TargetID && node.AgentID == p.AgentID {
			if selected.AgentID != (work.ID{}) {
				return trust.Identity{}, trust.ErrDenied
			}
			selected = node
		}
	}
	if selected.AgentID == (work.ID{}) {
		return trust.Identity{}, trust.ErrDenied
	}
	return selected, nil
}

func approvedInput(a WorkApproval, effect DesiredEffect, p Proposal, node trust.Identity) (*agentv1.WorkInput, work.Digest, error) {
	approved, proposed := effect.CanonicalInput.Bytes(), p.CanonicalInput.Bytes()
	if len(approved) == 0 || len(approved) > 256*1024 || !bytes.Equal(approved, proposed) {
		return nil, work.Digest{}, trust.ErrDenied
	}
	input := new(agentv1.WorkInput)
	if err := workcodec.Decode(approved, input); err != nil {
		return nil, work.Digest{}, err
	}
	action, err := workcodec.InputAction(input)
	if err != nil || action != a.RuntimeAction {
		return nil, work.Digest{}, trust.ErrDenied
	}
	digest, err := workcodec.InputDigest(input)
	if err != nil || digest != a.InputDigest {
		return nil, work.Digest{}, trust.ErrDenied
	}
	if !a.allowsBuild(input.GetRunBuild()) {
		return nil, work.Digest{}, trust.ErrDenied
	}
	if d := input.GetDeliverSecret(); d != nil {
		if !bytes.Equal(d.DeliveryKeyId, node.SealingKeyID[:]) || len(d.SealedValue) == 0 ||
			d.DestinationRef != node.TargetID.String() || d.Secret == nil || d.SecretId == "" ||
			d.Secret.VersionId == "" || d.Secret.Purpose == "" {
			return nil, work.Digest{}, trust.ErrDenied
		}
	}
	return input, digest, nil
}

func (a WorkApproval) allowsBuild(build *agentv1.RunBuild) bool {
	if build == nil {
		return a.Origin != Trigger
	}
	if a.Origin != Trigger && a.Operation.Authorization.Subject.Kind() != model.SubjectAutomation {
		return true
	}
	evidence := a.SystemEvidence
	return build.VerifyGitMembership && evidence.Writer == trust.API && !evidence.Disabled &&
		evidence.Scope == a.Operation.Authorization.Scope && evidence.PolicyGeneration == a.Operation.Authorization.PolicyGeneration &&
		evidence.SourceConnectionID != "" && build.SourceConnectionId == evidence.SourceConnectionID &&
		evidence.RepositoryID != "" && build.RepositoryId == evidence.RepositoryID &&
		evidence.Ref != "" && build.SourceRef == evidence.Ref && build.SourceCommit != ""
}

func makeEnvelope(ref ports.ApprovedStepRef, a WorkAuthority, node trust.Identity, input *agentv1.WorkInput, digest work.Digest, now time.Time) *agentv1.SignedEnvelope {
	scope := a.Effect.Scope
	expiry := earliest(now.Add(envelopeTTL), ref.Fence.ExpiresAt, a.Key.ExpiresAt, node.Current.ExpiresAt)
	if !a.Principal.ExpiresAt.IsZero() {
		expiry = earliest(expiry, a.Principal.ExpiresAt)
	}
	env := &agentv1.SignedEnvelope{
		InstallationId: scope.InstallationID.String(), OrgId: scope.OrganizationID.String(),
		AgentId: node.AgentID.String(), TargetKind: agentv1.TargetKind(node.Kind), TargetId: node.TargetID.String(),
		Role: agentv1.AgentRole(a.Effect.Role), Action: agentv1.Action(a.Approval.RuntimeAction), InputDigest: digest[:],
		PolicyGeneration: uint64(a.Principal.PolicyGeneration), EnrollmentGeneration: uint64(node.EnrollmentGeneration),
		TrustGeneration: uint64(node.TrustGeneration), OperationId: work.ID(ref.Key.OperationID).String(),
		Step: uint32(ref.Key.Step), Sequence: uint64(ref.Fence.Attempt),
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(expiry), KeyId: a.Key.ID,
		LeaseFence: uint64(ref.Fence.Token), Input: input, SigningFormat: 1, ProtocolVersion: 1,
		ResourceGeneration: uint64(a.Effect.Resource.Generation), Scope: agentv1.WorkScope(a.Effect.ScopeKind),
		ResourceId: a.Effect.Resource.ID.String(), ResourceFence: uint64(a.Effect.Resource.Fence), Attempt: ref.Fence.Attempt,
	}
	if scope.ProjectID != (work.ID{}) {
		env.ProjectId = scope.ProjectID.String()
	}
	if scope.EnvironmentID != (work.ID{}) {
		env.EnvironmentId = scope.EnvironmentID.String()
	}
	return env
}

func earliest(first time.Time, rest ...time.Time) time.Time {
	for _, t := range rest {
		if t.Before(first) {
			first = t
		}
	}
	return first
}

func (s *Service) signEnvelope(envelope *agentv1.SignedEnvelope) (ports.SignedEnvelope, error) {
	envelope.Nonce = make([]byte, 32)
	if _, err := rand.Read(envelope.Nonce); err != nil {
		return ports.SignedEnvelope{}, err
	}
	body, err := workcodec.SigningInput(envelope)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	public := s.key.PublicKey()
	signature, err := s.key.Sign(body)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	if !ed25519.Verify(public[:], body, signature) {
		return ports.SignedEnvelope{}, trust.ErrDenied
	}
	envelope.Signature = signature
	canonical, err := workcodec.Canonical(envelope)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return ports.SignedEnvelope(ports.NewWirePayload(canonical)), nil
}
