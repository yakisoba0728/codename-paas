package postgres

import (
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
)

func TestRolloutHoldPriority(t *testing.T) {
	row := sqlgen.LoadScopedHeldDeploymentRow{
		ActorKind: "ai", AiWriteDisabled: true, PrincipalRevoked: true, AcceptedPolicy: 1, CurrentPolicy: 2,
	}
	if got := rolloutHoldReason(row); got != model.ReasonAIDisabled {
		t.Fatalf("kill switch and revoked principal selected %q", got)
	}
	row.AiWriteDisabled = false
	if got := rolloutHoldReason(row); got != model.ReasonPrincipalRevoked {
		t.Fatalf("revoked principal and changed policy selected %q", got)
	}
	row.PrincipalRevoked = false
	if got := rolloutHoldReason(row); got != model.ReasonPolicyChanged {
		t.Fatalf("changed policy selected %q", got)
	}
}
