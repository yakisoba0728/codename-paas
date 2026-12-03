package builder

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

func TestGitBuildRejectsOptionLikeApprovedRefBeforeProviderCall(t *testing.T) {
	called := false
	build := GitBuild{
		Client: github.New(func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
			called = true
			return 400, nil, nil, nil
		}),
		AppJWT: func(context.Context, ports.SupplyJob) (secretvalue.Value, error) {
			return secretvalue.New([]byte("fixture.jwt")), nil
		},
	}
	job := ports.SupplyJob{Source: ports.DeploymentSource{Git: &ports.DeploymentGitSource{
		Installation: 2, Repository: 3,
		Revision: ports.SourceRevision{Ref: "refs/heads/--upload-pack", Commit: strings.Repeat("a", 40)},
	}}}
	if err := build.checkout(t.Context(), job, t.TempDir()); !errors.Is(err, github.ErrInput) || called {
		t.Fatalf("option-like approved ref reached provider or missed ErrInput: called=%v, err=%v", called, err)
	}
}
