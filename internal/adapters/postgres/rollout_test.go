package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestKubernetesProgressKeepsRetirementSeparateFromDrain(t *testing.T) {
	progress := releases.TargetProgress{Target: work.TargetRef{Kind: work.RuntimeKubernetes}}
	for _, step := range []struct {
		phase  releases.Phase
		effect releases.Effect
		want   string
	}{
		{0, 0, "Pending"},
		{releases.RestoreSelector, releases.Succeeded, "Shift"},
		{releases.Drain, releases.Succeeded, "Drain"},
		{releases.Retire, releases.Unknown, "Drain"},
		{releases.Retire, releases.Succeeded, "Ready"},
		{releases.Retire, releases.Failed, "Failed"},
	} {
		progress.Phase, progress.Effect = step.phase, step.effect
		if got := targetPhase(progress, false); got != step.want {
			t.Errorf("phase %v, effect %v: got %s, want %s", step.phase, step.effect, got, step.want)
		}
	}
	progress.Phase, progress.Effect = releases.Prepare, releases.Succeeded
	if got := targetPhase(progress, true); got != "Ready" {
		t.Fatalf("completed Kubernetes restart = %s", got)
	}
	if got := operationPhase(0); got != model.OperationQueued {
		t.Fatalf("operation without progress: %s", got)
	}
}

// A placement without slots reserves all replicas at once. A pinned placement
// names one host and an unsupported or out-of-range count is refused.
func TestInitialDockerPlacementReservability(t *testing.T) {
	pin := work.ID{15: 1}
	for _, item := range []struct {
		replicas  int32
		pin       work.ID
		supported bool
		want      bool
	}{
		{1, work.ID{}, true, true},
		{1, pin, true, true},
		{2, work.ID{}, true, true},
		{maxInitialDockerReplicas, work.ID{}, true, true},
		{2, pin, true, false},
		{2, work.ID{}, false, false},
		{0, work.ID{}, true, false},
		{-1, work.ID{}, true, false},
		{maxInitialDockerReplicas + 1, work.ID{}, true, false},
	} {
		placement := initialDockerPlacement{replicas: item.replicas, pin: item.pin, supported: item.supported}
		if got := placement.reservable(); got != item.want {
			t.Errorf("replicas %d, pinned %t, supported %t: reservable %t, want %t",
				item.replicas, item.pin != (work.ID{}), item.supported, got, item.want)
		}
	}
}

// The signer issues a Drain step only while the operation is in Shift or
// Drain, so a run discarding its failed candidate projects Drain, not the
// Verify that failed.
func TestDiscardingRunProjectsDrain(t *testing.T) {
	verify := releases.Result{Token: releases.Token{Phase: releases.Verify}, Effect: releases.Failed}
	run := &releases.Run{Status: releases.Pending, Results: []releases.Result{verify}}
	if phase, _, terminal := rolloutOperationStatus(run); phase != model.OperationVerify || terminal {
		t.Fatalf("pending run after Verify projects %s", phase)
	}
	run.Discarding = true
	if phase, reason, terminal := rolloutOperationStatus(run); phase != model.OperationDrain || reason != "" || terminal {
		t.Fatalf("discarding run projects %s %q %t", phase, reason, terminal)
	}
	run.Status = releases.Unsuccessful
	if phase, _, terminal := rolloutOperationStatus(run); phase != model.OperationFailed || !terminal {
		t.Fatalf("settled discard projects %s", phase)
	}
}
