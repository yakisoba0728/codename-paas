package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type (
	ID                     = work.ID
	Digest                 = work.Digest
	TenantScope            = model.TenantScope
	InstallAction          = model.InstallAction
	SubjectID              = model.SubjectID
	RequestID              = model.RequestID
	PlanID                 = model.PlanID
	OperationID            = model.OperationID
	ChallengeID            = model.ChallengeID
	Action                 = model.Action
	ChangePlan             = model.ChangePlan
	ConsumeEvidence        = model.ConsumeEvidence
	Operation              = model.Operation
	AuthorizedOperation    = model.AuthorizedOperation
	OperationAuthorization = model.OperationAuthorization
	PhaseChange            = model.PhaseChange
	Principal              = model.Subject
	VerifiedEnvelope       = runtime.VerifiedEnvelope
	JournalCheckpoint      = runtime.JournalCheckpoint
	WriteOnlyValue         = secretvalue.Value
	KeyProof               = secretvalue.Value
	MFAEvidence            = secretvalue.Value
	StepUpToken            = secretvalue.Value
)

type TxMode uint8

const (
	ReadOnly TxMode = iota + 1
	ReadWrite
	// Revocation writes only narrow access, so it stays open while a failed
	// upgrade holds installation writes.
	Revocation
)

type DispatchRef struct {
	OrganizationID ID
	OutboxID       ID
}

type DispatchNotice struct {
	DispatchRef
	BackupJob       bool
	ProviderJob     bool
	OperationID     OperationID
	Step            work.StepNumber
	TrustGeneration work.Generation
}

type StepKey struct {
	OrganizationID  ID
	OperationID     OperationID
	Step            work.StepNumber
	HolderID        ID
	TrustGeneration work.Generation
}

type LeaseFence struct {
	Key        StepKey
	Token      work.ResourceFence
	Attempt    uint32
	ExpiresAt  time.Time
	WorkDigest Digest
}

type StepReceipt struct {
	WorkDigest Digest
	Result     runtime.Receipt
}

type PlanHandler func(context.Context, TenantTx, ChangePlan) error

type AuditRecord struct {
	SubjectID   SubjectID
	Action      Action
	RequestID   RequestID
	OperationID OperationID
	Code        string
}

type DeniedAudit struct {
	AuditRecord
	Scope model.TenantScope
}

type ApprovedStepRef struct {
	Key   StepKey
	Fence LeaseFence
}

type AgentCheckpointRef struct {
	AgentID         ID
	TrustGeneration work.Generation
}

type SessionChallenge Digest

type AgentSessionRef struct {
	SessionID            ID
	AgentID              ID
	EnrollmentGeneration work.Generation
	TrustGeneration      work.Generation
}

type ApprovedAgentSessionRef struct {
	AgentSessionRef
	PolicyGeneration work.Generation
}

// WirePayload is the immutable canonical wire form owned by the agent transport and codec.
type WirePayload struct{ canonical string }

func NewWirePayload(canonical []byte) WirePayload { return WirePayload{canonical: string(canonical)} }
func (p WirePayload) Bytes() []byte               { return []byte(p.canonical) }

type (
	SignedEnvelope     WirePayload
	SignedJournalProof WirePayload
	SignedReport       WirePayload
	SignedCheckpoint   WirePayload
	SignedSessionLease WirePayload
	AgentFrame         WirePayload
	HelloSnapshot      WirePayload
	HelloResult        WirePayload
)

type VerifiedBuildRef struct {
	ArtifactID  ID
	ImageDigest Digest
}

type LocalTrust struct {
	InstallationID   ID
	TrustGeneration  work.Generation
	PolicyGeneration work.Generation
}

type LocalResourceState struct{ Resource work.ResourceRef }

type VerifiedCheckpoint struct {
	InstallationID  ID
	TrustGeneration work.Generation
	Journal         JournalCheckpoint
}

type VerifiedSessionLease struct {
	Session   AgentSessionRef
	Sequence  uint64
	ExpiresAt time.Time
}

type EnrollmentKey struct {
	OrganizationID ID
	EnrollmentID   ID
}

type EnrollmentRef struct {
	OperationID    OperationID
	NodeID         ID
	OrganizationID ID
}

type Certificate struct {
	ChainDER  []byte
	ExpiresAt time.Time
}

type PeerIdentity struct {
	InstallationID    ID
	OrganizationID    ID
	AgentID           ID
	TargetID          ID
	CertificateDigest Digest
}

type AuthenticatedAgent struct {
	Peer                 PeerIdentity
	EnrollmentGeneration work.Generation
	Roles                []work.AgentRole
}

type SessionEndReason string

type VerifiedReport struct {
	Session  AgentSessionRef
	Sequence uint64
	Digest   Digest
}

type CommittedReport struct {
	VerifiedReport
	Ack runtime.ReportAck
}

type ScopedResource struct {
	Scope    model.ScopeRef
	Resource work.ResourceRef
}

type PolicySnapshot struct {
	Generation work.Generation
	Risk       model.Risk
}

type ExecutionBoundary struct {
	Resource ScopedResource
	Policy   PolicySnapshot
}

type Decision struct {
	Allowed bool
	Code    string
}

type HumanSession struct {
	ID        ID
	Subject   SubjectID
	ExpiresAt time.Time
}

type ActionIntent struct {
	Action   Action
	Resource ScopedResource
	Digest   Digest
}

type StepUpChallenge struct {
	ID        ChallengeID
	ExpiresAt time.Time
}

type StepUpReceipt struct {
	ChallengeID ChallengeID
	ConsumedAt  time.Time
}
