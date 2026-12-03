package builder

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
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

func TestGitBuildHeldPreservesRetryAndSkipsCredentials(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	host, err := buildkit.New(buildkit.Config{
		DockerPath: "/usr/bin/true", SocketPath: "/var/run/docker.sock", ArtifactDir: dir, Managed: true,
		Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	member := ports.BuildMember{Server: work.ID{1}, Generation: 1}
	builder := GitBuild{
		Host: member, Platform: "linux/amd64", Client: github.New(nil), Builder: host,
		AppJWT: func(context.Context, ports.SupplyJob) (secretvalue.Value, error) {
			t.Fatal("보류 중 GitHub 자격을 요청함")
			return secretvalue.Value{}, nil
		},
		Publish: func(context.Context, ports.SupplyJob, buildkit.Artifact) (registry.PinnedImage, error) {
			t.Fatal("보류 중 결과를 게시함")
			return registry.PinnedImage{}, nil
		},
		Report: func(context.Context, ports.SupplyJob, ports.BuildMember, registry.PinnedImage) (work.ID, error) {
			t.Fatal("보류 중 성공 영수증을 발행함")
			return work.ID{}, nil
		},
	}
	job := ports.SupplyJob{Source: ports.DeploymentSource{Git: &ports.DeploymentGitSource{
		Platform: builder.Platform, Builders: []ports.BuildMember{member},
	}}}
	job.Ref.Organization, job.Scope.OrganizationID = work.ID{3}, work.ID{3}
	_, err = builder.Execute(t.Context(), job)
	var retry interface{ RetryAfter() time.Duration }
	if !errors.Is(err, buildkit.ErrIsolationHeld) || !errors.As(err, &retry) || retry.RetryAfter() != 5*time.Minute {
		t.Fatalf("GitBuild가 보류와 재시도 시각을 전달하지 않음: %v", err)
	}
}
