package ports

import "time"

type PlanDifferenceRecord struct {
	Component     string
	Reference     ID
	Change        string
	Before, After string
}

type PlanPresentation struct {
	Subject       ID
	SubjectName   string
	StaleReason   string
	StaleAt       time.Time
	SubjectKind   string
	OwnershipHost string
	OwnershipTXT  PendingTXT
	CreatedAt     time.Time
	Impact        string
	Differences   []PlanDifferenceRecord
	Approval      ID
	Operation     OperationID
	Release       ID
	// FreshMFA is whether applying the plan asks its author, when a person, to prove fresh MFA.
	FreshMFA bool
}

type ReleaseApprovalRecord struct {
	ID          ID
	Plan        PlanID
	Digest      Digest
	Project     ID
	Environment ID
	CreatedAt   time.Time
	ExpiresAt   time.Time
	DecidedBy   ID
	DecidedAt   *time.Time
	Phase       string
}

func (r ReleaseApprovalRecord) CursorPosition() (ID, time.Time) { return r.ID, r.CreatedAt }
