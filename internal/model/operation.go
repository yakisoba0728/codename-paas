package model

import (
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

type OperationPhase string

const (
	OperationQueued           OperationPhase = "Queued"
	OperationResolve          OperationPhase = "Resolve"
	OperationBuild            OperationPhase = "Build"
	OperationPublish          OperationPhase = "Publish"
	OperationPrepare          OperationPhase = "Prepare"
	OperationVerify           OperationPhase = "Verify"
	OperationShift            OperationPhase = "Shift"
	OperationDrain            OperationPhase = "Drain"
	OperationRetryWait        OperationPhase = "RetryWait"
	OperationCancelling       OperationPhase = "Cancelling"
	OperationSucceeded        OperationPhase = "Succeeded"
	OperationFailed           OperationPhase = "Failed"
	OperationCancelled        OperationPhase = "Cancelled"
	OperationHeld             OperationPhase = "Held"
	OperationPartiallyApplied OperationPhase = "PartiallyApplied"
)

func (p OperationPhase) Valid() bool {
	switch p {
	case OperationQueued, OperationResolve, OperationBuild, OperationPublish, OperationPrepare, OperationVerify,
		OperationShift, OperationDrain, OperationRetryWait, OperationCancelling, OperationSucceeded,
		OperationFailed, OperationCancelled, OperationHeld, OperationPartiallyApplied:
		return true
	default:
		return false
	}
}

// AllowsNewEffect reports whether the operation is in an execution phase.
// Callers still need to check the live lease and cancellation flag.
func (p OperationPhase) AllowsNewEffect() bool {
	switch p {
	case OperationQueued, OperationResolve, OperationBuild, OperationPublish, OperationPrepare,
		OperationVerify, OperationShift, OperationDrain, OperationRetryWait:
		return true
	case OperationCancelling, OperationHeld, OperationCancelled, OperationSucceeded, OperationFailed, OperationPartiallyApplied:
		return false
	default:
		return false
	}
}

type OperationReason string

const (
	ReasonResultUnknown      OperationReason = "result-unknown"
	ReasonPrincipalRevoked   OperationReason = "principal-revoked"
	ReasonAIDisabled         OperationReason = "ai-disabled"
	ReasonPolicyChanged      OperationReason = "policy-changed"
	ReasonRiskEscalated      OperationReason = "risk-escalated"
	ReasonCPHistoryRegressed OperationReason = "cp-history-regressed"
)

type PhaseChange struct {
	Phase  OperationPhase
	Reason OperationReason
	Detail string `json:",omitempty"`
}

func (p PhaseChange) Validate() error {
	if !p.Phase.Valid() {
		return errors.New("unknown operation phase")
	}
	if p.Phase == OperationHeld {
		switch p.Reason {
		case ReasonResultUnknown, ReasonPrincipalRevoked, ReasonAIDisabled, ReasonPolicyChanged, ReasonRiskEscalated, ReasonCPHistoryRegressed:
			return nil
		default:
			return errors.New("held operation requires a registered reason")
		}
	}
	if p.Reason != "" && (p.Phase != OperationCancelled || p.Reason != ReasonAIDisabled) {
		return errors.New("reason is invalid for operation phase")
	}
	return nil
}

type PlanPhase string

const (
	PlanPlanned          PlanPhase = "Planned"
	PlanAwaitingApproval PlanPhase = "AwaitingApproval"
	PlanReady            PlanPhase = "Ready"
	PlanApplied          PlanPhase = "Applied"
	PlanExpired          PlanPhase = "Expired"
	PlanStale            PlanPhase = "Stale"
	PlanDenied           PlanPhase = "Denied"
	PlanSuperseded       PlanPhase = "Superseded"
)

func (p PlanPhase) Valid() bool {
	switch p {
	case PlanPlanned, PlanAwaitingApproval, PlanReady, PlanApplied, PlanExpired, PlanStale, PlanDenied, PlanSuperseded:
		return true
	default:
		return false
	}
}

type ReleasePhase string

const (
	ReleasePending     ReleasePhase = "Pending"
	ReleaseReady       ReleasePhase = "Ready"
	ReleaseUnknown     ReleasePhase = "Unknown"
	ReleaseDegraded    ReleasePhase = "Degraded"
	ReleaseDiverged    ReleasePhase = "Diverged"
	ReleaseProgressing ReleasePhase = "Progressing"
	ReleaseReconciled  ReleasePhase = "Reconciled"
	ReleaseMixed       ReleasePhase = "Mixed"
)

func (p ReleasePhase) Valid() bool {
	switch p {
	case ReleasePending, ReleaseReady, ReleaseUnknown, ReleaseDegraded, ReleaseDiverged, ReleaseProgressing, ReleaseReconciled, ReleaseMixed:
		return true
	default:
		return false
	}
}

type Action string

type Risk string

const (
	RiskRead        Risk = "read"
	RiskSafe        Risk = "safe"
	RiskChange      Risk = "change"
	RiskSensitive   Risk = "sensitive"
	RiskDestructive Risk = "destructive"
)

type ChangePlan struct {
	ID             PlanID
	Scope          ScopeRef
	Action         Action
	Subject        SubjectID
	Phase          PlanPhase
	Digest         work.Digest
	BaseGeneration work.Generation
	Risk           Risk
	Irreversible   bool
	ExpiresAt      time.Time
}

type Operation struct {
	ID         OperationID
	Scope      ScopeRef
	PlanID     PlanID
	Action     Action
	Status     PhaseChange
	Generation work.Generation
}

type ConsumeEvidence struct {
	PlanID      PlanID
	PlanDigest  work.Digest
	OperationID OperationID
	PrincipalID SubjectID
}

type AuthorizedOperation struct {
	Operation     Operation
	Authorization OperationAuthorization
}

type OperationAuthorization struct {
	Subject          Subject
	Action           Action
	Scope            ScopeRef
	PolicyGeneration work.Generation
	PlanDigest       work.Digest
}
