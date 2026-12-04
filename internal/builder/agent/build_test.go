package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
)

func TestBuildStageErrorsKeepCheckoutAndPublishOutsideUserBuild(t *testing.T) {
	for _, stage := range []string{"checkout source", "publish OCI export"} {
		err := buildStageError(t.Context(), stage, buildkit.ErrArchive)
		if errors.Is(err, buildkit.ErrArchive) || errors.Is(err, buildkit.ErrBuildInterrupted) {
			t.Fatalf("%s error crosses the build classification boundary: %v", stage, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := buildStageError(ctx, "publish OCI export", buildkit.ErrArchive); !errors.Is(err, context.Canceled) {
		t.Fatalf("publish interruption = %v", err)
	}
}
