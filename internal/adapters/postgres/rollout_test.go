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

// A run that retires its failed candidate keeps the stage that failed as the
// operation phase until the retirement settles, so the operation never reads as
// a normal drain after a shift (D-012, E2E-09 ruling R-6).
func TestDiscardingRunKeepsTheFailedStage(t *testing.T) {
	for _, failed := range []releases.Phase{releases.Verify, releases.Prepare} {
		result := releases.Result{Token: releases.Token{Phase: failed}, Effect: releases.Failed}
		run := &releases.Run{Status: releases.Pending, Results: []releases.Result{result}, Discarding: true}
		want := operationPhase(failed)
		if phase, reason, terminal := rolloutOperationStatus(run); phase != want || reason != "" || terminal {
			t.Fatalf("discarding run after %v projects %s %q %t, want %s", failed, phase, reason, terminal, want)
		}
		run.Status = releases.Unsuccessful
		if phase, _, terminal := rolloutOperationStatus(run); phase != model.OperationFailed || !terminal {
			t.Fatalf("settled discard projects %s", phase)
		}
	}
}
