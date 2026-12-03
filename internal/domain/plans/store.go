package plans

import (
	"context"
	"encoding/json"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Store interface {
	InTenant(ports.TenantTx) (Rows, error)
}

// Rows are bound to the caller's transaction. Missing lookups return zero rows.
type Rows interface {
	LockOrganizationForApply(context.Context) error
	// Boundary resolves the parent chain, active grant, risk and live generations under the transaction.
	// It validates the input according to the action before deriving the change units.
	Boundary(context.Context, ports.Principal, model.Action, ports.ScopedResource, json.RawMessage) (Boundary, error)
	LockOrganizationForApply(context.Context) error
	LockIdempotency(context.Context, IdempotencyRef, time.Time) (IdempotencyRecord, error)
	PutIdempotency(context.Context, IdempotencyRef, IdempotencyRecord) error
	Metadata(context.Context, model.PlanID) (Metadata, error)
	InsertMetadata(context.Context, model.PlanID, Metadata) error
	SetPhase(context.Context, model.PlanID, model.PlanPhase) error
	// Pending locks all open slots for this AI token within the organization.
	Pending(context.Context, model.SubjectID) ([]Pending, error)
	PutPending(context.Context, model.SubjectID, model.PlanID, int) error
	DeletePending(context.Context, model.PlanID) error
	ApprovalForPlan(context.Context, model.PlanID) (Approval, error)
	InsertApproval(context.Context, Approval) error
	DecideApproval(context.Context, model.PlanID, model.SubjectID, ports.StepUpReceipt, bool) error
	ConsumeApproval(context.Context, work.ID, model.PlanID) error
	CheckApplyLimit(context.Context, model.SubjectID, time.Time) error
	RecordAcceptance(context.Context, model.OperationID) error
}

type ChangeUnit struct {
	Target     work.ID
	Transition model.Action
}

type Boundary struct {
	RequireApproval bool
	SubjectName     string
	Access          policy.Access
	Resource        ports.ScopedResource
	Policy          ports.PolicySnapshot
	TrustGeneration work.Generation
	Irreversible    bool
	RequireFreshMFA bool
	Changes         []ChangeUnit
	DiffDigest      work.Digest
}

type Metadata struct {
	SubjectName      string `json:"SubjectName,omitempty"`
	SubjectKind      model.SubjectKind
	Credential       policy.Credential
	Resource         ports.ScopedResource
	PolicyGeneration work.Generation
	TrustGeneration  work.Generation
	ChangeCount      int
	Input            json.RawMessage
	DiffDigest       work.Digest
}

type IdempotencyRef struct {
	Subject model.SubjectID
	Scope   model.ScopeRef
	Action  model.Action
	Key     work.Digest
}

type IdempotencyRecord struct {
	Digest      work.Digest
	PlanID      model.PlanID
	OperationID model.OperationID
	ExpiresAt   time.Time
}

type Pending struct {
	Plan     model.ChangePlan
	Resource ports.ScopedResource
	Slot     int
}

type Approval struct {
	ID        work.ID
	PlanID    model.PlanID
	Digest    work.Digest
	ExpiresAt time.Time
	Decider   model.SubjectID
	Receipt   ports.StepUpReceipt
	Denied    bool
	Consumed  bool
}

// TransactionRegistry identifies handlers whose only effects commit with apply.
type TransactionRegistry interface {
	CompletesInTransaction(ports.TenantTx, model.Action) bool
}
