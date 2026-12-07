package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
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

// Only the run of this operation that is retiring its failed candidate skips
// the stage-start authority check.
func TestDiscardingRunSkipsTheAuthorityHold(t *testing.T) {
	op := work.ID{1}
	run := &releases.Run{Plan: releases.Plan{OperationID: op}, Status: releases.Pending, Discarding: true}
	if !discardingRun(releases.State{Run: run}, op) {
		t.Fatal("a pending discard must go ahead without the stage-start authority check")
	}
	for name, state := range map[string]releases.State{
		"no run":          {},
		"other operation": {Run: &releases.Run{Plan: releases.Plan{OperationID: work.ID{2}}, Status: releases.Pending, Discarding: true}},
		"not discarding":  {Run: &releases.Run{Plan: releases.Plan{OperationID: op}, Status: releases.Pending}},
		"settled":         {Run: &releases.Run{Plan: releases.Plan{OperationID: op}, Status: releases.Unsuccessful, Discarding: true}},
		"result unknown":  {Run: &releases.Run{Plan: releases.Plan{OperationID: op}, Status: releases.EffectUnknown, Discarding: true}},
	} {
		if discardingRun(state, op) {
			t.Errorf("%s must keep the stage-start authority check", name)
		}
	}
}

// A discarding run goes past every authority hold, a changed policy included:
// the signer signs the retirement with the node session's generation
// (failed-candidate follow-up ruling R-1). Other steps keep policy-changed.
func TestDiscardSkipsEveryAuthorityHold(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  sqlgen.LoadScopedHeldDeploymentRow
		want bool
	}{
		{"no hold", sqlgen.LoadScopedHeldDeploymentRow{AcceptedPolicy: 1, CurrentPolicy: 1}, false},
		{"principal revoked", sqlgen.LoadScopedHeldDeploymentRow{PrincipalRevoked: true, AcceptedPolicy: 1, CurrentPolicy: 1}, true},
		{"ai disabled", sqlgen.LoadScopedHeldDeploymentRow{ActorKind: "ai", AiWriteDisabled: true, AcceptedPolicy: 1, CurrentPolicy: 1}, true},
		{"policy changed", sqlgen.LoadScopedHeldDeploymentRow{AcceptedPolicy: 1, CurrentPolicy: 2}, true},
		{"revoked and policy changed", sqlgen.LoadScopedHeldDeploymentRow{PrincipalRevoked: true, AcceptedPolicy: 1, CurrentPolicy: 2}, true},
	} {
		if got := discardMaySkipHold(tc.row); got != tc.want {
			t.Errorf("%s: discard skips the hold %t, want %t", tc.name, got, tc.want)
		}
	}
}
