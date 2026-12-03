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
