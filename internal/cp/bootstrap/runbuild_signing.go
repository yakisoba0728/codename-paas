package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func approvedRunBuild(job ports.SupplyJob, material []postgres.BuildMaterial) ([]byte, error) {
	git := job.Source.Git
	secrets := make(map[string]work.ID, len(material)-2)
	for _, entry := range material[2:] {
		secrets[entry.Key] = entry.Ref.VersionID
	}
	return agentwire.EncodeRunBuild(agentwire.RunBuildInput{
		Pool: git.Pool, Artifact: job.Artifact, Source: work.ID(git.Revision.Source), PushVersion: job.Source.PushCredential,
		RepositoryID: strconv.FormatInt(git.Repository, 10), Ref: string(git.Revision.Ref), Commit: git.Revision.Commit,
		Context: git.Build.Context, File: git.Build.Dockerfile, Target: git.Build.Target, Repository: job.Source.Repository,
		Arguments: git.Build.Args, Secrets: secrets,
	})
}

func approvedBuildDelivery(artifact work.ID, node postgres.BuildNode, material postgres.BuildMaterial, sealed []byte) ([]byte, error) {
	return agentwire.EncodeBuildDelivery(agentwire.BuildDeliveryInput{
		Artifact: artifact, Secret: material.Ref.SecretID, Version: material.Ref.VersionID,
		Key: material.Key, Purpose: string(material.Ref.Purpose), KeyID: node.KeyID, Sealed: sealed,
	})
}

type buildSigningView struct {
	*workEvidence
	approval postgres.SigningBuildApproval
	previous signer.Attempts
}

func (s workEvidenceStore) buildStep(ctx context.Context, tx *postgres.SigningStepTx, key ports.StepKey,
	run func(context.Context, signer.WorkTx) error) error {
	approval, err := tx.BuildApproval(ctx)
	if err != nil {
		return err
	}
	p, err := tx.BuildProposal(ctx)
	if err != nil {
		return err
	}
	node, material, err := tx.ApprovedBuilder(ctx, approval.Job, p.Agent)
	if err != nil {
		return err
	}
	if p.Target != node.Target || p.Artifact != approval.Job.Artifact || p.Policy != node.Policy || p.Enrollment != node.Enrollment {
		return trust.ErrDenied
	}
	view, err := s.buildSigningView(ctx, tx, approval, node, p)
	if err != nil {
		return err
	}
	if err := view.checkPredecessors(ctx, material); err != nil {
		return err
	}
	return run(ctx, view)
}

func (s workEvidenceStore) buildSigningView(ctx context.Context, tx *postgres.SigningStepTx, a postgres.SigningBuildApproval,
	node postgres.BuildNode, p postgres.BuildProposal) (*buildSigningView, error) {
	agent := tx.Agent(node.Agent)
	row, err := agent.Identity(ctx)
	if err != nil {
		return nil, err
	}
	certs, err := x509.ParseCertificates(row.Certificate)
	if err != nil || len(certs) == 0 || row.Target != node.Target || row.SealID != node.KeyID ||
		row.Enrollment != uint64(node.Enrollment) || row.Trust != uint64(a.Job.Ref.TrustGeneration) || !slices.Equal(row.RoleNames, []string{"builder"}) {
		return nil, trust.ErrDenied
	}
	key, err := agent.SigningKey(ctx, s.keyID, row.Trust)
	if err != nil {
		return nil, err
	}
	certificate := trust.Certificate{EnrollmentGeneration: node.Enrollment, TrustGeneration: a.Job.Ref.TrustGeneration,
		Certificate: ports.Certificate{ExpiresAt: row.ExpiresAt}, Fingerprint: sha256.Sum256(certs[0].Raw), IssuedAt: certs[0].NotBefore}
	identity := trust.Identity{
		Target:  trust.Target{InstallationID: s.installation, OrganizationID: a.Job.Ref.Organization, TargetID: node.Target, Kind: trust.Server},
		AgentID: node.Agent, Roles: []work.AgentRole{work.RoleBuilder}, PublicKey: row.PublicKey, SealingKeyID: node.KeyID, Current: certificate,
		EnrollmentGeneration: certificate.EnrollmentGeneration, TrustGeneration: certificate.TrustGeneration,
	}
	ev := &workEvidence{tx: tx, node: identity, key: key, scope: a.Job.Scope, role: work.RoleBuilder,
		resource: work.ResourceRef{ID: a.Job.Artifact, Generation: 1, Fence: p.ResourceFence},
		evidence: postgres.ManagedStepEvidence{Lease: p.Lease, Agent: p.Agent, Target: p.Target, Input: p.Input,
			Policy: uint64(p.Policy), Nonce: p.Nonce, Issued: p.Issued, Expires: p.Expires, Signature: p.Signature,
			SigningKeyID: p.SigningKeyID, UnsignedPredecessors: p.UnsignedPredecessors}}
	return &buildSigningView{workEvidence: ev, approval: a}, nil
}

func (e *buildSigningView) checkPredecessors(ctx context.Context, material []postgres.BuildMaterial) error {
	p, job := e.evidence, e.approval.Job
	build, batch, index, ok := work.BuildStepPosition(p.Lease.Key.Step)
	if !ok || p.Lease.Attempt == 0 || p.Lease.Attempt > work.MaxBuildAttempt {
		return trust.ErrDenied
	}
	if batch == 0 {
		batch = p.Lease.Attempt
	}
	if err := e.checkBuildRetry(ctx, build, batch); err != nil {
		return err
	}
	var err error
	if p.Lease.Key.Step == build {
		err = e.checkMaterialReceipts(ctx, build, batch, material)
		if err == nil {
			e.approvedBytes, err = approvedRunBuild(job, material)
		}
	} else {
		if index >= len(material) {
			return trust.ErrDenied
		}
		input, decodeErr := agentwire.DecodeEnvelopeInput(p.Input)
		if decodeErr != nil || input.GetDeliverSecret() == nil {
			return trust.ErrDenied
		}
		e.approvedBytes, err = approvedBuildDelivery(job.Artifact, postgres.BuildNode{KeyID: e.node.SealingKeyID}, material[index],
			input.GetDeliverSecret().GetSealedValue())
	}
	if err != nil {
		return err
	}
	e.approvedInput, err = agentwire.DecodeSignerInput(e.approvedBytes)
	if err != nil {
		return err
	}
	e.action = e.approvedInput.Action
	return e.checkPreviousAttempt(ctx)
}

func (e *buildSigningView) checkBuildRetry(ctx context.Context, build work.StepNumber, batch uint32) error {
	switch {
	case batch > 1:
		terminal, err := e.checkedBuildTerminal(ctx, build, batch-1)
		if err != nil {
			return err
		}
		if terminal.receipt.ReceiptPhase != agentwire.Rejected || terminal.receipt.Code != string(errcode.RUN002) ||
			time.Now().Before(terminal.at.Add(work.BuildRetryDelay)) || terminal.input.Action != work.ActionRunBuild ||
			terminal.receipt.AgentId != e.node.AgentID.String() {
			return trust.ErrDenied
		}
	case build > work.BuildStepStart:
		terminal, err := e.checkedBuildTerminal(ctx, work.PreviousBuildStep(build), 0)
		if err != nil {
			return err
		}
		if terminal.receipt.ReceiptPhase != agentwire.Completed || terminal.receipt.Code != string(errcode.RUN002) ||
			time.Now().Before(terminal.at.Add(work.BuildRetryDelay)) || terminal.input.Action != work.ActionRunBuild {
			return trust.ErrDenied
		}
	}
	return nil
}

func (e *buildSigningView) checkMaterialReceipts(ctx context.Context, build work.StepNumber, batch uint32,
	material []postgres.BuildMaterial) error {
	for i, m := range material {
		step, ok := work.BuildDeliveryStep(build, batch, i)
		if !ok {
			return trust.ErrDenied
		}
		proof, err := e.checkedBuildTerminal(ctx, step, 0)
		if err != nil {
			return err
		}
		ref, ok := proof.input.DeliveryTarget()
		if !ok || proof.receipt.AgentId != e.node.AgentID.String() || proof.receipt.TargetId != e.node.TargetID.String() ||
			proof.receipt.ReceiptPhase != agentwire.Completed || proof.receipt.Code != "" || proof.verified.IssuedAt.Add(work.BuildCredentialTTL).Before(time.Now()) ||
			ref.DestinationRef != "build:"+e.approval.Job.Artifact.String() || ref.KeyID != e.node.SealingKeyID ||
			ref.SecretID != m.Ref.SecretID.String() || ref.VersionID != m.Ref.VersionID.String() || ref.Purpose != string(m.Ref.Purpose) {
			return trust.ErrDenied
		}
	}
	return nil
}

type checkedBuilderReceipt struct {
	at       time.Time
	receipt  *agentwire.Receipt
	verified agentwire.SignerEnvelope
	input    agentwire.SignerInput
	encoded  ports.SignedEnvelope
}

func (e *buildSigningView) checkedBuildTerminal(ctx context.Context, step work.StepNumber, attempt uint32) (checkedBuilderReceipt, error) {
	status, stored, err := e.tx.BuildTerminalProof(ctx, step, attempt)
	if err != nil {
		return checkedBuilderReceipt{}, err
	}
	agent := e.tx.Agent(status.Agent)
	node, err := agent.ReportingIdentity(ctx)
	if err != nil {
		return checkedBuilderReceipt{}, err
	}
	intent, err := agent.SignedBuildIntent(ctx, stored)
	if err != nil {
		return checkedBuilderReceipt{}, err
	}
	session := agentAuthorityTx{tx: agent, row: node, key: e.key, now: time.Now(),
		scope: postgres.AgentScope{Installation: e.scope.InstallationID, Org: e.scope.OrganizationID, Agent: status.Agent}}
	parsed, err := agentwire.DecodeCommittedReceipt(stored.SigningBytes, stored.Signature)
	if err != nil {
		return checkedBuilderReceipt{}, trust.ErrDenied
	}
	receipt, err := session.verifyCommittedReceipt(stored, parsed.GetReportProof().GetReportSequence())
	if err != nil {
		return checkedBuilderReceipt{}, trust.ErrDenied
	}
	envelope, input, err := session.verifySignedBuilderEnvelope(stored, intent)
	if err != nil || stored.Resource != e.approval.Job.Artifact || envelope.ProjectID != e.scope.ProjectID ||
		envelope.EnvironmentID != e.scope.EnvironmentID || envelope.PolicyGeneration != work.Generation(e.evidence.Policy) {
		return checkedBuilderReceipt{}, trust.ErrDenied
	}
	signed, err := envelope.EncodeSigned(intent.Nonce, intent.Signature)
	return checkedBuilderReceipt{at: status.Verified, receipt: receipt, verified: envelope, input: input,
		encoded: ports.SignedEnvelope(ports.NewWirePayload(signed))}, err
}

func (e *buildSigningView) checkPreviousAttempt(ctx context.Context) error {
	p := e.evidence
	if len(p.Signature) != 0 || p.Lease.Attempt == 1 || p.UnsignedPredecessors {
		return nil
	}
	prior, err := e.checkedBuildTerminal(ctx, p.Lease.Key.Step, p.Lease.Attempt-1)
	if err != nil {
		return err
	}
	if prior.receipt.ReceiptPhase != agentwire.Rejected || prior.receipt.Code != string(errcode.RUN002) ||
		time.Now().Before(prior.at.Add(work.BuildRetryDelay)) || prior.input.Action != e.action {
		return trust.ErrDenied
	}
	encoded, err := agentwire.Encode(prior.receipt)
	if err != nil {
		return err
	}
	proof := prior.receipt.GetReportProof()
	session, err := work.ParseID(proof.GetSessionId())
	if err != nil {
		return trust.ErrDenied
	}
	e.previous = signer.Attempts{Latest: prior.encoded, Receipt: ports.SignedReport(ports.NewWirePayload(encoded)),
		ReportSession: signer.ReportSession{Writer: trust.Signer, TargetID: e.node.TargetID, KeyID: proof.GetKeyId(), Challenge: ports.SessionChallenge(work.SessionChallenge(session)),
			Ref: ports.AgentSessionRef{SessionID: session, AgentID: e.node.AgentID, TrustGeneration: e.node.TrustGeneration,
				EnrollmentGeneration: e.node.EnrollmentGeneration}}}
	return nil
}

func (e *buildSigningView) Attempts(ctx context.Context) (signer.Attempts, error) {
	if e.previous.Latest != (ports.SignedEnvelope{}) {
		return e.previous, nil
	}
	return e.workEvidence.Attempts(ctx)
}

func (e *buildSigningView) Authority(ctx context.Context) (signer.WorkAuthority, error) {
	a, job := e.approval, e.approval.Job
	origin, kind := signer.Managed, model.SubjectHuman
	if a.ActorKind == "ai" {
		kind = model.SubjectAutomation
	}
	if a.Observation != (work.ID{}) {
		origin, kind = signer.Trigger, model.SubjectSystem
	}
	subject, err := model.NewSubject(model.SubjectID(a.Principal), kind)
	if err != nil {
		return signer.WorkAuthority{}, trust.ErrDenied
	}
	policy, group := work.Generation(e.evidence.Policy), job.Source.Git.Pool
	const action model.Action = "planAppDeploy"
	plan := ports.ChangePlan{ID: ports.PlanID(a.Plan), Scope: job.Scope, Action: action, Subject: subject.ID(), Digest: a.PlanDigest, Phase: model.PlanApplied}
	git := job.Source.Git
	return signer.WorkAuthority{
		Installation: trust.InstallState{Writer: trust.Signer, Generation: e.node.TrustGeneration},
		Approval: signer.WorkApproval{Writer: trust.API, Origin: origin, Plan: plan, Step: e.evidence.Lease.Key.Step,
			AssignmentGroup: group, ResourceID: job.Artifact, InputDigest: e.approvedInput.Digest, RuntimeAction: e.action, CredentialID: a.Credential,
			SystemEvidence: signer.SystemEvidence{Writer: trust.API, ID: a.Observation, Scope: job.Scope, PolicyGeneration: policy,
				InputDigest: e.approvedInput.Digest, SourceConnectionID: work.ID(git.Revision.Source).String(),
				RepositoryID: strconv.FormatInt(git.Repository, 10), Ref: string(git.Revision.Ref), Commit: git.Revision.Commit},
			Operation: ports.AuthorizedOperation{
				Operation:     ports.Operation{ID: job.Ref.Operation, Scope: job.Scope, PlanID: plan.ID, Action: action, Status: model.PhaseChange{Phase: a.Phase}},
				Authorization: model.OperationAuthorization{Subject: subject, Action: action, Scope: job.Scope, PolicyGeneration: policy, PlanDigest: a.PlanDigest},
			}},
		Principal: signer.CurrentPrincipal{Writer: trust.API, Subject: subject, Scope: job.Scope, CredentialID: a.Credential,
			PolicyGeneration: policy, Allowed: true, ExpiryCheckedAtAcceptance: origin == signer.Managed},
		Effect: signer.DesiredEffect{Writer: trust.API, GroupID: group, Scope: job.Scope, ScopeKind: work.ScopeEnvironment, Resource: e.resource,
			Role: work.RoleBuilder, CanonicalInput: ports.NewWirePayload(e.approvedBytes)},
		Bindings: []signer.TargetBinding{{Writer: trust.API, IdentityWriter: trust.Signer, GroupID: group, Scope: job.Scope, Node: e.node}},
		Key: signer.KeyRecord{Writer: trust.Signer, ID: e.key.ID, InstallationID: e.scope.InstallationID, Generation: e.node.TrustGeneration,
			Public: e.key.Public, NotBefore: e.key.NotBefore, ExpiresAt: e.key.Expires},
	}, nil
}
