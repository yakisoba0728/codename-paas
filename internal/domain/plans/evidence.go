package plans

import "github.com/codename-dev/codename/internal/model"

// EvidencePolicy lets a plan action opt into stricter or action-specific evidence.
type EvidencePolicy interface {
	AllowApprovedIrreversible(model.Action) bool
	RequireApplyMFA(model.Action) bool
}
