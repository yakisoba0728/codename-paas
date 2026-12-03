package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
)

type Repository interface {
	InTenantTx(context.Context, TenantScope, TxMode, func(context.Context, TenantTx) error) error
	InInstallTx(context.Context, InstallAction, TxMode, func(context.Context, InstallTx) error) error
}
type RLSSession interface {
	Scope() TenantScope
	PrincipalID() SubjectID
	TraceID() RequestID
}
type TenantTx interface {
	Session() RLSSession
	Organizations() OrganizationRows
	Projects() ProjectRows
	Plans() PlanRows
	Operations() OperationRows
	Trust() TrustRows
	Inventory() InventoryRows
	Workloads() WorkloadRows
	Routes() RouteRows
	Observations() ObservationRows
	Secrets() SecretMetadataRows
	Outbox() OutboxRows
	StepLeases() StepLeases
}
type InstallTx interface {
	Installation() InstallationRows
	Checkpoints() RecoveryCheckpointRows
	Identity() InstallIdentityRows
}
type PlanRows interface {
	GetForApply(context.Context, PlanID) (ChangePlan, error)
	Insert(context.Context, ChangePlan) error
	Consume(context.Context, ConsumeEvidence) error
}
type OperationRows interface {
	Get(context.Context, OperationID) (Operation, error)
	InsertAuthorized(context.Context, AuthorizedOperation) error
	SetPhase(context.Context, OperationID, LeaseFence, PhaseChange) error
}
type DispatchHandler func(context.Context, DispatchNotice) error

type Dispatcher interface {
	Dispatch(context.Context, DispatchRef) error
	Consume(context.Context, DispatchHandler) error
}
type TxBinder interface {
	WithDispatchTx(context.Context, DispatchRef, func(context.Context, DispatchTx) error) error
}
type DispatchTx interface {
	LockPending(context.Context) (DispatchNotice, error)
	Enqueue(context.Context, DispatchNotice) error
	MarkPublished(context.Context) error
}
type StepLeases interface {
	Acquire(context.Context, StepKey) (LeaseFence, error)
	Renew(context.Context, LeaseFence) (LeaseFence, error)
	Complete(context.Context, LeaseFence, StepReceipt) error
}
type PlanRegistry interface {
	Lookup(Action) (PlanHandler, bool)
}
type Audit interface {
	AppendInTx(context.Context, TenantTx, AuditRecord) error
	AppendDenied(context.Context, DeniedAudit) error
}

type WorkSigner interface {
	SignApprovedStep(context.Context, ApprovedStepRef) (SignedEnvelope, error)
	VerifyAndAdvanceJournal(context.Context, AgentCheckpointRef, SignedJournalProof) (JournalCheckpoint, error)
	VerifyBuilderEvidence(context.Context, ApprovedStepRef, SignedReport) (VerifiedBuildRef, error)
	SignCheckpoint(context.Context, AgentCheckpointRef, SessionChallenge) (SignedCheckpoint, error)
	SignSessionLease(context.Context, ApprovedAgentSessionRef) (SignedSessionLease, error)
}
type WorkVerifier interface {
	Verify(context.Context, SignedEnvelope, LocalTrust, LocalResourceState) (VerifiedEnvelope, error)
	VerifyCheckpoint(context.Context, SignedCheckpoint, LocalTrust, SessionChallenge) (VerifiedCheckpoint, error)
	VerifySessionLease(context.Context, SignedSessionLease, LocalTrust, AgentSessionRef) (VerifiedSessionLease, error)
}
type NodeIssuer interface {
	IssueApprovedIdentity(context.Context, EnrollmentRef, KeyProof) (Certificate, error)
	Renew(context.Context, AuthenticatedAgent, SignedReport) (Certificate, error)
	// ConfirmRenewalHello records adoption after successful hello and journal verification.
	ConfirmRenewalHello(context.Context, AuthenticatedAgent) error
}
type AgentSession interface {
	Identity() AuthenticatedAgent
	Send(context.Context, SignedEnvelope) error
	Receive(context.Context) (AgentFrame, error)
	Acknowledge(context.Context, CommittedReport) error
	Close(context.Context, SessionEndReason) error
}
type AgentSessions interface {
	Open(context.Context, PeerIdentity, HelloSnapshot) (AgentSession, HelloResult, error)
	VerifyReport(context.Context, AgentSessionRef, SignedReport) (VerifiedReport, error)
	CommitReportInTx(context.Context, TenantTx, VerifiedReport) (CommittedReport, error)
}
type Authorizer interface {
	Decide(context.Context, Principal, Action, ScopedResource, PolicySnapshot) (Decision, error)
	RecheckExecution(context.Context, OperationAuthorization, ExecutionBoundary) (Decision, error)
}
type StepUpAuthenticator interface {
	Begin(context.Context, HumanSession, ActionIntent, []Digest) (StepUpChallenge, error)
	Verify(context.Context, HumanSession, ChallengeID, MFAEvidence) (StepUpToken, error)
	ConsumeInTx(context.Context, TenantTx, HumanSession, ActionIntent, StepUpToken) (StepUpReceipt, error)
}
type Clock = clock.Clock
type Timer = clock.Timer
type IDSource = id.IDSource

type SecretStore interface {
	StageInTx(context.Context, TenantTx, PlanRef, SecretPurpose, WriteOnlyValue) (StagedValueRef, error)
	PutVersionInTx(context.Context, TenantTx, ApprovedValueRef) (SecretVersionRef, error)
	ListMetadata(context.Context, TenantTx, SecretFilter) (SecretMetadataPage, error)
}
type SecretDelivery interface {
	SealForTarget(context.Context, ApprovedStepRef, SecretVersionRef, AgentRef) (SealedValue, error)
	WithProviderCredential(context.Context, VerifiedProviderAction, func(CredentialSink) error) error
}
type DNSProvider interface {
	CheckAccess(context.Context, ProviderAccountRef, ZoneRef) (ScopeReport, error)
	Lookup(context.Context, ZoneRef, Hostname) (ProviderRecordState, error)
	Reconcile(context.Context, ZoneRef, OwnedRecordIntent) (ProviderRecordRef, error)
	DeleteOwned(context.Context, ZoneRef, ProviderRecordRef, ExpectedRecord) error
}
type TunnelProvider interface {
	CheckAccess(context.Context, ProviderAccountRef) (ScopeReport, error)
	Ensure(context.Context, PlacementGroupRef, OwnedTunnelIntent) (ProviderTunnelRef, error)
	ApplyIngress(context.Context, ProviderTunnelRef, IngressIntent) (ConfigurationReceipt, error)
	Observe(context.Context, ProviderTunnelRef) (ConnectorObservation, error)
	Rotate(context.Context, ProviderTunnelRef, ApprovedStepRef) (RotationEvidence, error)
	DeleteOwned(context.Context, ProviderTunnelRef, OwnerProof) error
}
type TailnetProvider interface {
	CheckAccess(context.Context, ProviderAccountRef, TagSet) (ScopeReport, error)
	IssueOneOffKey(context.Context, EnrollmentRef, TagSet, time.Time) (*JoinMaterial, error)
}
type ProviderMaterialIntake interface {
	AcceptIssued(context.Context, ApprovedStepRef, SealedProviderMaterial) (SecretVersionRef, error)
}

type TriggerSource interface {
	ObserveApprovedRef(context.Context, SourceConnectionRef, ApprovedGitRef) (SourceRevision, error)
	AcceptDelivery(context.Context, VerifiedDelivery) (SourceRevision, error)
}
type HostUpgrade interface {
	VerifyCandidate(context.Context, TrustedMetadataRef, ReleaseRef) (VerifiedRelease, error)
	ApplyLocally(context.Context, LocalUpgradeAuthorization, VerifiedRelease) (UpgradeReceipt, error)
	RevertLocally(context.Context, LocalUpgradeAuthorization, UpgradeReceipt) error
}
type RecoveryWitness interface {
	Highest(context.Context, InstallationRef) (VerifiedCheckpoint, error)
	Advance(context.Context, VerifiedCheckpoint, NextRecoveryProof) (VerifiedCheckpoint, error)
	RecordPriorCPStopped(context.Context, InstallationRef, OperatorAttestation) error
}
