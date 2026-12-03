package plans

import "github.com/codename-dev/codename/internal/model"

// EvidencePolicy opts a plan action into additional evidence handling without
// changing the defaults of other plan actions.
type EvidencePolicy interface {
	AllowApprovedIrreversible(model.Action) bool
	RequireApplyMFA(model.Action) bool
}
