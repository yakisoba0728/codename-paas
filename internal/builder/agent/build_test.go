package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports/runtime"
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

type checkedOutSource struct{}

func (checkedOutSource) CheckoutWithReadToken(context.Context, int64, string, secretvalue.Value, string, string, string) error {
	return nil
}

type exportedArtifact buildkit.Artifact

func (a exportedArtifact) Build(context.Context, buildkit.Request) (buildkit.Artifact, error) {
	return buildkit.Artifact(a), nil
}

func (exportedArtifact) ResourcePrefix() string { return "cn-test-" }

func TestRunClassifiesInvalidArchiveDuringPublishAsPlatformFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.tar")
	if err := os.WriteFile(path, []byte("broken OCI archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := exportedArtifact{Path: path, Digest: runtime.Digest{1}}
	build := Build{Repository: "https://registry.example.test/fixture/app"}
	_, err := build.Run(t.Context(), checkedOutSource{}, artifact,
		func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
			t.Fatal("invalid export reached the registry")
			return 0, nil, nil, nil
		})
	if err == nil || !strings.Contains(err.Error(), "publish OCI export: "+buildkit.ErrArchive.Error()) ||
		errors.Is(err, buildkit.ErrArchive) || errors.Is(err, buildkit.ErrBuildInterrupted) {
		t.Fatalf("publish returned %v", err)
	}
}
