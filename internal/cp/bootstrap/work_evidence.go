package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type workEvidenceStore struct {
	store         *postgres.Store
	installation  work.ID
	keyID         string
	retryVersions *heldRetryHellos
}

func (s workEvidenceStore) InStep(ctx context.Context, key ports.StepKey, run func(context.Context, signer.WorkTx) error) error {
	err := s.store.InSigningStep(ctx, s.installation, key, func(tx *postgres.SigningStepTx) error {
		if role, err := tx.IntentRole(ctx); err != nil {
			return err
		} else if role == connectorRole {
			return s.kubernetesStep(ctx, tx, key, run)
		} else if role == "builder" {
			return s.buildStep(ctx, tx, key, run)
		}
		evidence, err := tx.Evidence(ctx)
		if err != nil {
			return err
		}
		agent := tx.Agent(evidence.Agent)
		node, err := signableNode(ctx, agent, evidence)
		if err != nil {
			return err
		}
		if err := s.approveDockerSecrets(ctx, tx, &evidence, node); err != nil {
			return err
		}
		retired, route, err := s.approvedEffect(ctx, tx, evidence, node)
		if err != nil {
			return err
		}
		active, err := agent.SigningKey(ctx, s.keyID, uint64(key.TrustGeneration))
		if err != nil {
			return err
		}
		view, err := newWorkEvidence(tx, evidence, node, active, s.installation, retired, route)
		if err != nil {
			return err
		}
		view.retryVersions = s.retryVersions
		return run(ctx, view)
	})
	if errors.Is(err, postgres.ErrNotFound) || errors.Is(err, postgres.ErrTenantScope) {
		return trust.ErrDenied
	}
	return err
}

// signableNode reads the node a step addresses once the step may be signed
// under the authority and policy generation it carries.
func signableNode(ctx context.Context, agent *postgres.AgentTx, evidence postgres.ManagedStepEvidence) (postgres.AgentIdentityRow, error) {
	node, err := agent.Identity(ctx)
	if err != nil {
		return node, err
	}
	if !stepSignable(evidence) || !sessionPolicy(evidence, node) {
		return node, trust.ErrDenied
	}
	return node, nil
}

func (s workEvidenceStore) approvedEffect(ctx context.Context, tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence,
	node postgres.AgentIdentityRow) (retiredInstance, []byte, error) {
	switch evidence.Stage {
	case postgres.StageShift:
		if len(evidence.Signature) != 0 {
			return retiredInstance{}, evidence.Input, nil
		}
		route, err := s.shifting(ctx, tx, evidence)
		if err == nil {
			err = tx.LockCurrentRouteTransition(ctx, evidence.Shift)
		}
		if err == nil {
			err = s.notDiscarded(ctx, tx, evidence)
		}
		return retiredInstance{}, route, err
	case postgres.StageDrain:
		if len(evidence.Signature) != 0 {
			retired, err := proposedRetirement(evidence.Input)
			if err != nil {
				return retiredInstance{}, nil, trust.ErrDenied
			}
			return retired, nil, nil
		}
		retired, err := s.retiring(ctx, tx, evidence, node.PublicKey)
		return retired, nil, err
	case postgres.StagePrepare:
		if !runtimeSecretDelivery(evidence) {
			if err := s.approvePrivatePrepare(ctx, tx, evidence, node); err != nil {
				return retiredInstance{}, nil, err
			}
		}
		if evidence.Action != "planAppRestart" {
			return retiredInstance{}, nil, nil
		}
		return retiredInstance{}, nil, s.approveRestart(ctx, tx, evidence, node.PublicKey)
	case postgres.StageVerify:
	}
	return retiredInstance{}, nil, trust.ErrDenied
}

func (s workEvidenceStore) approveRestart(ctx context.Context, tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence,
	nodeKey [32]byte) error {
	receipt, err := tx.PriorRestartReceipt(ctx, evidence, sameRevisionPlacement(evidence))
	if err != nil {
		return err
	}
	prepared, ok := verifyPriorWork(s.installation, evidence, nodeKey, receipt)
	if !ok || !ensuresRevision(prepared, evidence, evidence.PreviousOrdinal) {
		return trust.ErrDenied
	}
	shifts, err := approvedRouteSet(ctx, tx, evidence)
	if err != nil {
		return err
	}
	for _, shift := range shifts {
		evidence.Shift = shift
		done, err := s.checkedRouteOnItsEdge(ctx, tx, evidence, false)
		if err != nil || done.Operation != prepared.Operation {
			return trust.ErrDenied
		}
	}
	return nil
}

func (s workEvidenceStore) retiring(ctx context.Context, tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence,
	publicKey [32]byte) (retiredInstance, error) {
	if discardTarget(evidence) {
		return s.discarding(ctx, tx, evidence, publicKey)
	}
	shifts, err := approvedRouteSet(ctx, tx, evidence)
	if err != nil {
		return retiredInstance{}, err
	}
	for _, shift := range shifts {
		evidence.Shift = shift
		if _, err := s.checkedRouteOnItsEdge(ctx, tx, evidence, true); err != nil {
			return retiredInstance{}, err
		}
	}
	receipts, err := tx.PriorReceipts(ctx, evidence)
	if err != nil {
		return retiredInstance{}, err
	}
	if len(receipts) == 0 {
		return retiredInstance{}, trust.ErrDenied
	}
	candidate, err := agentwire.DecodeCommittedReceipt(receipts[0].SigningBytes, receipts[0].Signature)
	if err != nil || !matchesDockerPreparedStep(evidence, work.StepNumber(candidate.Step)) {
		return retiredInstance{}, trust.ErrDenied
	}
	prepared := work.StepNumber(candidate.Step)
	reports, err := tx.ReadinessReports(ctx, prepared, evidence.Target)
	if err != nil {
		return retiredInstance{}, err
	}
	retired, ok := drainEvidence(s.installation, evidence, publicKey, receipts, reports, time.Now())
	if !ok {
		return retiredInstance{}, trust.ErrDenied
	}
	return retired, nil
}

type workEvidence struct {
	retryVersions     *heldRetryHellos
	heldRetryEvidence *postgres.HeldRetrySigningEvidence
	tx                *postgres.SigningStepTx
	evidence          postgres.ManagedStepEvidence
	node              trust.Identity
	key               postgres.WorkSigningKeyRow
	scope             model.ScopeRef
	resource          work.ResourceRef
	role              work.AgentRole
	action            work.ActionKind
	approvedInput     agentwire.SignerInput
	approvedBytes     []byte
	restoringRestart  bool
}

func newWorkEvidence(tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence, row postgres.AgentIdentityRow,
	key postgres.WorkSigningKeyRow, installation work.ID, retired retiredInstance, route []byte) (*workEvidence, error) {
	roleName, role := "workload", work.RoleWorkload
	if evidence.Stage == postgres.StageShift {
		roleName, role = "edge", work.RoleEdge
	}
	view, err := nodeWorkEvidence(tx, evidence, row, key, installation, roleName, role, trust.Server)
	if err != nil {
		return nil, err
	}
	switch evidence.Stage {
	case postgres.StageShift:
		view.action, view.approvedBytes = work.ActionApplyRoute, route
		view.approvedInput, err = agentwire.DecodeSignerInput(route)
	case postgres.StageDrain:
		view.action = work.ActionRetireRevision
		view.approvedInput, view.approvedBytes, err = agentwire.PrepareDockerRetirement(agentwire.DockerRetirementInput{
			Application: evidence.Application, Service: evidence.Service, Revision: retired.Revision,
			RestartOrdinal: retired.Ordinal, DrainTimeout: evidence.Limits.DrainTimeout,
		})
	case postgres.StagePrepare:
		if evidence.PullDelivery {
			return approvedPullDelivery(view, row.SealID)
		}
		if runtimeSecretDelivery(evidence) {
			return approvedRuntimeDelivery(view, row.SealID)
		}
		view.action = work.ActionEnsureRevision
		view.approvedInput, view.approvedBytes, err = approvedDockerRevision(evidence)
	case postgres.StageVerify:
		return nil, trust.ErrDenied
	}
	return view, err
}

func checkedEvidencePort(port int32) uint32 {
	if port <= 0 || port > 65535 {
		return 0
	}
	return uint32(port)
}

// nodeWorkEvidence binds a step to the single-role node identity it addresses.
// The caller supplies the input it approved for that node.
func nodeWorkEvidence(tx *postgres.SigningStepTx, evidence postgres.ManagedStepEvidence, row postgres.AgentIdentityRow,
	key postgres.WorkSigningKeyRow, installation work.ID, roleName string, role work.AgentRole, kind trust.TargetKind) (*workEvidence, error) {
	certs, err := x509.ParseCertificates(row.Certificate)
	if err != nil || len(certs) == 0 || len(row.RoleNames) != 1 || row.RoleNames[0] != roleName ||
		row.Enrollment != evidence.Enrollment || row.Target != evidence.Target || row.Trust != uint64(evidence.Lease.Key.TrustGeneration) ||
		checkedEvidencePort(evidence.Port) == 0 || evidence.Lease.Attempt == 0 || evidence.Nonce == ([32]byte{}) {
		return nil, trust.ErrDenied
	}
	scope := model.ScopeRef{InstallationID: installation, OrganizationID: evidence.Lease.Key.OrganizationID,
		ProjectID: evidence.Project, EnvironmentID: evidence.Environment}
	resource := work.ResourceRef{ID: evidence.Resource, Generation: work.Generation(evidence.Generation), Fence: work.ResourceFence(evidence.Fence)}
	certificate := trust.Certificate{
		EnrollmentGeneration: work.Generation(row.Enrollment), TrustGeneration: work.Generation(row.Trust),
		Certificate: ports.Certificate{ExpiresAt: row.ExpiresAt}, Fingerprint: sha256.Sum256(certs[0].Raw), IssuedAt: certs[0].NotBefore,
	}
	node := trust.Identity{
		Target:  trust.Target{InstallationID: installation, OrganizationID: scope.OrganizationID, TargetID: row.Target, Kind: kind},
		AgentID: evidence.Agent, Roles: []work.AgentRole{role}, EnrollmentGeneration: certificate.EnrollmentGeneration,
		TrustGeneration: certificate.TrustGeneration, PublicKey: row.PublicKey, SealingKeyID: row.SealID, Current: certificate,
	}
	return &workEvidence{tx: tx, evidence: evidence, node: node, key: key, scope: scope, resource: resource,
		role: role}, nil
}

func (e *workEvidence) Authority(context.Context) (signer.WorkAuthority, error) {
	row, policy := e.evidence, work.Generation(e.evidence.Policy)
	origin, kind := signer.Managed, model.SubjectHuman
	if row.ActorKind == "ai" {
		kind = model.SubjectAutomation
	}
	var system signer.SystemEvidence
	if row.Observation != (work.ID{}) {
		origin, kind = signer.Trigger, model.SubjectSystem
		system = signer.SystemEvidence{Writer: trust.API, ID: row.Observation, VerifiedBuild: row.VerifiedBuild,
			Scope: e.scope, PolicyGeneration: policy, InputDigest: e.approvedInput.Digest}
	}
	subject, err := model.NewSubject(model.SubjectID(row.Principal), kind)
	if err != nil {
		return signer.WorkAuthority{}, trust.ErrDenied
	}
	action := row.Action
	plan := ports.ChangePlan{ID: ports.PlanID(row.Plan), Scope: e.scope, Action: action, Subject: subject.ID(),
		Digest: row.PlanDigest, Phase: model.PlanApplied}
	return signer.WorkAuthority{
		Installation: trust.InstallState{Writer: trust.Signer, Generation: e.node.TrustGeneration},
		Approval: signer.WorkApproval{Writer: trust.API, Origin: origin, SystemEvidence: system, Plan: plan, Step: row.Lease.Key.Step,
			AssignmentGroup: row.Group, ResourceID: row.Resource, InputDigest: e.approvedInput.Digest,
			RuntimeAction: e.action, CredentialID: row.Credential, RestartOrdinal: row.RestartOrdinal,
			PreviousOrdinal: row.PreviousOrdinal, RestoringRestart: e.restoringRestart,
			Operation: ports.AuthorizedOperation{
				Operation: ports.Operation{ID: row.Lease.Key.OperationID, Scope: e.scope, PlanID: plan.ID, Action: action,
					Status: model.PhaseChange{Phase: row.Phase}},
				Authorization: model.OperationAuthorization{Subject: subject, Action: action, Scope: e.scope,
					PolicyGeneration: policy, PlanDigest: row.PlanDigest},
			}},
		Principal: signer.CurrentPrincipal{Writer: trust.API, Subject: subject, Scope: e.scope, CredentialID: row.Credential,
			PolicyGeneration: policy, Allowed: true, ExpiryCheckedAtAcceptance: origin == signer.Managed},
		Effect: signer.DesiredEffect{Writer: trust.API, GroupID: row.Group, Scope: e.scope, ScopeKind: work.ScopeEnvironment,
			Resource: e.resource, Role: e.role, CanonicalInput: ports.NewWirePayload(e.approvedBytes)},
		Bindings: []signer.TargetBinding{{Writer: trust.API, IdentityWriter: trust.Signer, GroupID: row.Group, Scope: e.scope, Node: e.node}},
		Key: signer.KeyRecord{Writer: trust.Signer, ID: e.key.ID, InstallationID: e.scope.InstallationID,
			Generation: e.node.TrustGeneration, Public: e.key.Public, NotBefore: e.key.NotBefore, ExpiresAt: e.key.Expires},
	}, nil
}

func (e *workEvidence) Proposal(context.Context) (signer.Proposal, error) {
	return signer.Proposal{
		PolicyGeneration: work.Generation(e.evidence.Policy), EnrollmentGeneration: e.node.EnrollmentGeneration,
		CertificateFingerprint: e.node.Current.Fingerprint, Lease: e.evidence.Lease, TargetID: e.evidence.Target, AgentID: e.evidence.Agent,
		Resource: e.resource, CanonicalInput: ports.NewWirePayload(e.evidence.Input),
		IssuedAt: e.evidence.Issued, ExpiresAt: e.evidence.Expires, Nonce: e.evidence.Nonce,
	}, nil
}

func (e *workEvidence) Attempts(ctx context.Context) (signer.Attempts, error) {
	if len(e.evidence.Signature) != 0 {
		raw, err := e.restore(time.Now())
		return signer.Attempts{Latest: ports.SignedEnvelope(ports.NewWirePayload(raw))}, err
	}
	prior, err := e.readHeldRetry(ctx)
	if err != nil || prior.PriorAttempt == 0 {
		return signer.Attempts{UnsignedPredecessors: e.evidence.UnsignedPredecessors}, err
	}
	request := ports.HeldRetryAgentRequest{Scope: e.scope, Target: e.evidence.Target, Agent: e.evidence.Agent,
		Trust: e.node.TrustGeneration, Enrollment: e.node.EnrollmentGeneration, Action: e.action}
	session, err := e.tx.HeldRetryCheckpointSession(ctx, request)
	if err != nil || !e.retryVersions.allows(request.Scope.OrganizationID, request.Agent, session, request.Action) {
		return signer.Attempts{}, trust.ErrDenied
	}
	row := e.evidence
	row.Lease.Attempt, row.Lease.Token = prior.PriorAttempt, prior.PriorLeaseFence
	row.Issued, row.Expires, row.Nonce = prior.Issued, prior.Expires, prior.Nonce
	row.Signature, row.SigningKeyID = prior.Signature, prior.KeyID
	raw, err := e.restoreWork(row)
	if err != nil {
		return signer.Attempts{}, err
	}
	return signer.Attempts{Latest: ports.SignedEnvelope(ports.NewWirePayload(raw)), HeldRetry: signer.HeldRetryProof{
		Org: e.scope.OrganizationID, Parent: work.ID(row.Lease.Key.OperationID), Step: row.Lease.Key.Step,
		Digest: row.Lease.WorkDigest, PriorAttempt: prior.PriorAttempt, Plan: prior.Plan, Resolution: prior.Resolution,
		Applied: true, Human: true, Retry: true,
	}}, nil
}

func (e *workEvidence) readHeldRetry(ctx context.Context) (postgres.HeldRetrySigningEvidence, error) {
	if e.heldRetryEvidence != nil {
		return *e.heldRetryEvidence, nil
	}
	return e.tx.HeldRetryEvidence(ctx, e.evidence)
}

func (e *workEvidence) StoreEnvelope(ctx context.Context, raw ports.SignedEnvelope) error {
	envelope := new(agentwire.SignedEnvelope)
	if agentwire.Decode(ports.WirePayload(raw).Bytes(), envelope) != nil || envelope.KeyId != e.key.ID ||
		envelope.Sequence != uint64(e.evidence.Lease.Attempt) || len(envelope.Signature) != ed25519.SignatureSize {
		return trust.ErrDenied
	}
	return e.tx.StoreSignature(ctx, envelope.Sequence, envelope.KeyId, envelope.Signature)
}

func (e *workEvidence) restore(now time.Time) ([]byte, error) {
	row := e.evidence
	if !now.Before(row.Expires) || !now.Before(row.Lease.ExpiresAt) {
		return nil, trust.ErrDenied
	}
	return e.restoreWork(row)
}

func (e *workEvidence) restoreWork(row postgres.ManagedStepEvidence) ([]byte, error) {
	if row.SigningKeyID != e.key.ID || len(row.Signature) != ed25519.SignatureSize {
		return nil, trust.ErrDenied
	}
	envelope, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{
				OperationID: work.ID(row.Lease.Key.OperationID), AgentID: row.Agent, TargetID: row.Target, Step: row.Lease.Key.Step,
				Sequence: uint64(row.Lease.Attempt), Attempt: row.Lease.Attempt, TrustGeneration: e.node.TrustGeneration,
				EnrollmentGeneration: e.node.EnrollmentGeneration, ResourceGeneration: e.resource.Generation,
				LeaseFence: row.Lease.Token, ResourceFence: e.resource.Fence,
			},
			InputDigest: e.approvedInput.Digest, PolicyGeneration: work.Generation(row.Policy), KeyID: e.key.ID, ExpiresAt: row.Expires,
		},
		InstallationID: e.scope.InstallationID, OrganizationID: e.scope.OrganizationID, ProjectID: e.scope.ProjectID,
		EnvironmentID: e.scope.EnvironmentID, ResourceID: e.resource.ID, ClusterTarget: e.node.Kind == trust.Cluster, Role: e.role,
		Scope: work.ScopeEnvironment, IssuedAt: row.Issued, Input: e.approvedInput,
	})
	if err != nil || envelope.WorkDigest != row.Lease.WorkDigest {
		return nil, trust.ErrDenied
	}
	body, err := envelope.SigningInput(row.Nonce)
	if err != nil || !ed25519.Verify(e.key.Public[:], body, row.Signature) {
		return nil, trust.ErrDenied
	}
	return envelope.EncodeSigned(row.Nonce, row.Signature)
}
