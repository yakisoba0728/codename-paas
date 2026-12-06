package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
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
	Origin           WorkOrigin
	SystemEvidence   SystemEvidence
	Writer           trust.Writer
	Operation        ports.AuthorizedOperation
	Plan             ports.ChangePlan
	Step             work.StepNumber
	AssignmentGroup  work.ID
	ResourceID       work.ID
	InputDigest      work.Digest
	RuntimeAction    work.ActionKind
	CredentialID     work.ID
	RestartOrdinal   uint64
	PreviousOrdinal  uint64
	RestoringRestart bool
}

type SystemEvidence struct {
	Writer                                        trust.Writer
	ID, VerifiedBuild                             work.ID
	Scope                                         model.ScopeRef
	PolicyGeneration                              work.Generation
	InputDigest                                   work.Digest
	Disabled                                      bool
	SourceConnectionID, RepositoryID, Ref, Commit string
}

type CurrentPrincipal struct {
	Writer           trust.Writer
	Subject          ports.Principal
	CredentialID     work.ID
	Scope            model.ScopeRef
	PolicyGeneration work.Generation
	Allowed, Revoked bool
	ExpiresAt        time.Time
	// ExpiryCheckedAtAcceptance records the expiry policy for admitted managed work.
	ExpiryCheckedAtAcceptance bool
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
	IssuedAt, ExpiresAt                    time.Time
	Nonce                                  [32]byte
}

type Attempts struct {
	Latest ports.SignedEnvelope
	// UnsignedPredecessors is set by a signer-owned evidence read under the step lock.
	UnsignedPredecessors bool
	// Receipt is only a candidate; it gains authority when verified against
	// the prior signed intent, signer-owned session, and current node key.
	Receipt       ports.SignedReport
	ReportSession ReportSession
	// HeldRetry is read from applied human review by the signer transaction.
	HeldRetry HeldRetryProof
}

type HeldRetryProof struct {
	Plan, Resolution      work.ID
	Org, Parent           work.ID
	Step                  work.StepNumber
	Digest                work.Digest
	PriorAttempt          uint32
	Applied, Human, Retry bool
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
	result, err := s.signEnvelope(envelope, proposal.Nonce)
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

func prepareWork(ref ports.ApprovedStepRef, a WorkAuthority, p Proposal, now time.Time) (*workcodec.SignerEnvelope, trust.Identity, error) {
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
	input, err := approvedInput(a.Approval, a.Effect, p, node)
	if err != nil {
		return nil, trust.Identity{}, err
	}
	prepared := makeEnvelope(ref, a, node, input, now)
	if p.Nonce != ([32]byte{}) {
		if p.IssuedAt.IsZero() || p.IssuedAt.After(now) || !p.ExpiresAt.After(now) ||
			p.ExpiresAt.After(prepared.ExpiresAt) || p.ExpiresAt.Sub(p.IssuedAt) > envelopeTTL {
			return nil, trust.Identity{}, trust.ErrDenied
		}
		prepared.IssuedAt, prepared.ExpiresAt = p.IssuedAt, p.ExpiresAt
	}
	env, err := workcodec.PrepareSignerEnvelope(prepared)
	if err != nil || env.WorkDigest != ref.Fence.WorkDigest || !env.ExpiresAt.After(now) {
		return nil, trust.Identity{}, trust.ErrDenied
	}
	return &env, node, nil
}

func (a WorkApproval) allows(ref ports.ApprovedStepRef, effect DesiredEffect) bool {
	op, auth, plan := a.Operation.Operation, a.Operation.Authorization, a.Plan
	if !op.Status.Phase.AllowsNewEffect() {
		return false
	}
	return a.Writer == trust.API && effect.Writer == trust.API && op.ID == ref.Key.OperationID &&
		op.Scope.OrganizationID == ref.Key.OrganizationID && a.Step == ref.Key.Step &&
		op.Action != "" && op.Action == auth.Action && op.Action == plan.Action &&
		op.Scope == auth.Scope && op.Scope == plan.Scope && op.Scope == effect.Scope &&
		op.PlanID != (ports.PlanID{}) && op.PlanID == plan.ID && plan.Phase == model.PlanApplied &&
		auth.Subject.Valid() && auth.Subject.ID() == plan.Subject && auth.PlanDigest == plan.Digest &&
		auth.PlanDigest != (work.Digest{}) && auth.PolicyGeneration != 0 &&
		a.AssignmentGroup != (work.ID{}) && a.AssignmentGroup == effect.GroupID &&
		a.ResourceID != (work.ID{}) && a.ResourceID == effect.Resource.ID && a.InputDigest != (work.Digest{}) &&
		a.allowsOrigin(effect.Role)
}

func (a WorkApproval) allowsOrigin(role work.AgentRole) bool {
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
		return system && (role == work.RoleBuilder &&
			(a.RuntimeAction == work.ActionRunBuild || a.RuntimeAction == work.ActionDeliverSecret) ||
			a.allowsTriggeredRelease(role, a.RuntimeAction))
	default:
		return false
	}
}

func (a WorkApproval) allowsTriggeredRelease(role work.AgentRole, action work.ActionKind) bool {
	return a.Operation.Operation.Action == "planAppDeploy" && a.SystemEvidence.VerifiedBuild != (work.ID{}) &&
		(role == work.RoleWorkload && (action == work.ActionEnsureRevision || action == work.ActionRetireRevision ||
			action == work.ActionDeliverSecret && runtimeDeliveryStep(a.Step)) ||
			role == work.RoleEdge && action == work.ActionApplyRoute)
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
	return p.CredentialID != (work.ID{}) && (p.expiryCheckedAtAcceptance(a.Origin) || now.Before(p.ExpiresAt))
}

func (p CurrentPrincipal) expiryCheckedAtAcceptance(origin WorkOrigin) bool {
	return origin == Managed && p.ExpiryCheckedAtAcceptance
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

func approvedInput(a WorkApproval, effect DesiredEffect, p Proposal, node trust.Identity) (workcodec.SignerInput, error) {
	approved, proposed := effect.CanonicalInput.Bytes(), p.CanonicalInput.Bytes()
	if len(approved) == 0 || len(approved) > 256*1024 || !bytes.Equal(approved, proposed) {
		return workcodec.SignerInput{}, trust.ErrDenied
	}
	input, err := workcodec.DecodeSignerInput(approved)
	if err != nil {
		return workcodec.SignerInput{}, err
	}
	if input.Action != a.RuntimeAction || input.Digest != a.InputDigest || !a.allowsBuild(input, effect.Role) ||
		!a.allowsRestart(input) {
		return workcodec.SignerInput{}, trust.ErrDenied
	}
	if d, ok := input.DeliveryTarget(); ok {
		destination := node.TargetID.String()
		switch {
		case effect.Role == work.RoleBuilder:
			destination = "build:" + effect.Resource.ID.String()
		case effect.Role == work.RoleWorkload && d.Purpose == workcodec.RegistryPullPurpose:
			step, _, err := workcodec.ParsePullDestination(d.DestinationRef)
			if err != nil || step == a.Step {
				return workcodec.SignerInput{}, trust.ErrDenied
			}
			destination = d.DestinationRef
		case effect.Role == work.RoleWorkload:
			if d.Purpose != work.RuntimeSecretPurpose || !runtimeDeliveryStep(a.Step) {
				return workcodec.SignerInput{}, trust.ErrDenied
			}
		}
		if d.KeyID != node.SealingKeyID || !d.HasCiphertext || d.DestinationRef != destination ||
			d.SecretID == "" || d.VersionID == "" || d.Purpose == "" {
			return workcodec.SignerInput{}, trust.ErrDenied
		}
	}
	return input, nil
}

// allowsRestart limits a restart to starting the approved ordinal and retiring an older one.
func (a WorkApproval) allowsRestart(input workcodec.SignerInput) bool {
	if a.Operation.Operation.Action != "planAppRestart" {
		return true
	}
	if a.RestartOrdinal == 0 {
		return false
	}
	switch a.RuntimeAction {
	case work.ActionEnsureRevision:
		if a.RestoringRestart {
			return input.IsKubernetesRestart() && a.PreviousOrdinal < a.RestartOrdinal && input.RestartOrdinal() == a.PreviousOrdinal
		}
		return input.RestartOrdinal() == a.RestartOrdinal
	case work.ActionRetireRevision:
		return input.RetiredOrdinal() < a.RestartOrdinal
	case work.ActionApplyRoute:
		return true
	case work.ActionDeliverSecret:
		delivery, ok := input.DeliveryTarget()
		return ok && delivery.Purpose == work.RuntimeSecretPurpose && runtimeDeliveryStep(a.Step)
	case work.ActionSetReplicas, work.ActionEnsureVolume, work.ActionRunBuild,
		work.ActionApplyAgentUpgrade, work.ActionEnsureTunnelConnector, work.ActionRetireTunnelConnector:
	}
	return false
}

func runtimeDeliveryStep(step work.StepNumber) bool {
	_, _, ok := work.ParseDockerSecretStep(step)
	return ok
}

func (a WorkApproval) allowsBuild(input workcodec.SignerInput, role work.AgentRole) bool {
	build, ok := input.BuildSource()
	if !ok {
		return a.Origin != Trigger || role == work.RoleBuilder && input.Action == work.ActionDeliverSecret || a.allowsTriggeredRelease(role, input.Action)
	}
	if a.Origin != Trigger && a.Operation.Authorization.Subject.Kind() != model.SubjectAutomation {
		return true
	}
	evidence := a.SystemEvidence
	return build.VerifyMembership && evidence.Writer == trust.API && !evidence.Disabled &&
		evidence.Scope == a.Operation.Authorization.Scope && evidence.PolicyGeneration == a.Operation.Authorization.PolicyGeneration &&
		evidence.SourceConnectionID != "" && build.ConnectionID == evidence.SourceConnectionID &&
		evidence.RepositoryID != "" && build.RepositoryID == evidence.RepositoryID &&
		evidence.Ref != "" && build.Ref == evidence.Ref && build.Commit != "" &&
		(a.Origin != Trigger || build.Commit == evidence.Commit)
}

func makeEnvelope(ref ports.ApprovedStepRef, a WorkAuthority, node trust.Identity, input workcodec.SignerInput, now time.Time) workcodec.SignerEnvelope {
	scope, resource := a.Effect.Scope, a.Effect.Resource
	expiry := earliest(now.Add(envelopeTTL), ref.Fence.ExpiresAt, a.Key.ExpiresAt, node.Current.ExpiresAt)
	if !a.Principal.expiryCheckedAtAcceptance(a.Approval.Origin) && !a.Principal.ExpiresAt.IsZero() {
		expiry = earliest(expiry, a.Principal.ExpiresAt)
	}
	return workcodec.SignerEnvelope{
		WorkAuthorization: workcodec.WorkAuthorization{
			WorkAttempt: workcodec.WorkAttempt{
				AgentID: node.AgentID, TargetID: node.TargetID, OperationID: work.ID(ref.Key.OperationID),
				TrustGeneration: node.TrustGeneration, EnrollmentGeneration: node.EnrollmentGeneration,
				ResourceGeneration: resource.Generation, ResourceFence: resource.Fence, LeaseFence: ref.Fence.Token,
				Step: ref.Key.Step, Sequence: uint64(ref.Fence.Attempt), Attempt: ref.Fence.Attempt,
			},
			InputDigest: input.Digest, PolicyGeneration: a.Principal.PolicyGeneration, KeyID: a.Key.ID, ExpiresAt: expiry,
		},
		InstallationID: scope.InstallationID, OrganizationID: scope.OrganizationID,
		ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID, ResourceID: resource.ID,
		ClusterTarget: node.Kind == trust.Cluster, Role: a.Effect.Role, Scope: a.Effect.ScopeKind, IssuedAt: now, Input: input,
	}
}

func earliest(first time.Time, rest ...time.Time) time.Time {
	for _, t := range rest {
		if t.Before(first) {
			first = t
		}
	}
	return first
}

func (s *Service) signEnvelope(envelope *workcodec.SignerEnvelope, nonce [32]byte) (ports.SignedEnvelope, error) {
	if nonce == ([32]byte{}) {
		if _, err := rand.Read(nonce[:]); err != nil {
			return ports.SignedEnvelope{}, err
		}
	}
	body, err := envelope.SigningInput(nonce)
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
	canonical, err := envelope.EncodeSigned(nonce, signature)
	if err != nil {
		return ports.SignedEnvelope{}, err
	}
	return ports.SignedEnvelope(ports.NewWirePayload(canonical)), nil
}
