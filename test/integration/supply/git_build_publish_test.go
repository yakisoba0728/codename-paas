//go:build integration

package supply_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/builder"
	buildagent "github.com/codename-dev/codename/internal/builder/agent"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestApprovedGitBuildPublishesPinnedOCI(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("requires the isolated Docker supply fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	docker.ensureImage(t, ctx, buildkit.NetworkImage)
	server := distributionFixture(t, ctx, docker)
	registryClient := distributionClient(t, server)
	artifacts := t.TempDir()
	requireNoError(t, os.Chmod(artifacts, 0o700))
	buildExecutor, err := buildkit.New(buildkit.Config{
		DockerPath: dockerPath, SocketPath: dockerSocket, ArtifactDir: artifacts, ResourcePrefix: cacheFixturePrefix(t, docker, "cn-r4git"),
		Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}},
	})
	requireNoError(t, err)
	commit := strings.Repeat("a", 40)
	member := ports.BuildMember{Server: work.ID{11}, Generation: 2}
	job := ports.SupplyJob{
		Ref:   ports.SupplyWorkRef{Organization: work.ID{5}, Operation: ports.OperationID{9}, TrustGeneration: 1},
		Scope: model.ScopeRef{InstallationID: work.ID{1}, OrganizationID: work.ID{5}, ProjectID: work.ID{2}, EnvironmentID: work.ID{3}},
		Source: ports.DeploymentSource{Registry: work.ID{8}, RegistryGeneration: 1, Repository: registryClient.Repository(),
			Git: &ports.DeploymentGitSource{Revision: ports.SourceRevision{Source: ports.SourceConnectionRef{6}, Ref: "refs/heads/main", Commit: commit},
				Installation: 12, Repository: 34, Pool: work.ID{12}, PoolGeneration: 1, Platform: "linux/amd64", MaxConcurrent: 1,
				Builders: []ports.BuildMember{member}, Build: ports.DockerfileInput{Context: "service", Dockerfile: "Containerfile", Target: "fixture"}}},
	}
	var reported registry.PinnedImage
	build := builder.GitBuild{
		Host: member, Platform: "linux/amd64", Client: newBuildGitHub(t, commit), Builder: buildExecutor,
		AppJWT: func(context.Context, ports.SupplyJob) (secretvalue.Value, error) {
			return secretvalue.New([]byte("jwt.fixture")), nil
		},
		Publish: builder.PublishBuildArchive(registryClient, func(context.Context, ports.SupplyJob) (secretvalue.Value, error) {
			return secretvalue.Value{}, nil
		}),
		Report: func(_ context.Context, approved ports.SupplyJob, host ports.BuildMember, image registry.PinnedImage) (work.ID, error) {
			if approved.Ref != job.Ref || host != member || image.Digest == (work.Digest{}) {
				t.Fatal("builder report did not match the approved job, host and digest")
			}
			reported = image
			return work.ID{44}, nil
		},
	}
	wrong := build
	wrong.Host.Generation++
	if _, err := wrong.Execute(ctx, job); err == nil {
		t.Fatal("an unapproved builder generation was used")
	}
	evidence, err := build.Execute(ctx, job)
	requireNoError(t, err)
	if evidence != (work.ID{44}) {
		t.Fatalf("build outcome lacked verified evidence reference: %s", evidence)
	}
	assertEmpty(t, artifacts)
	job.Source.Git, job.Source.Image = nil, reported.Digest
	checkDistributionOCIProof(t, ctx, registryClient, job)
}

func TestAgentRepositoryTokenBuildPublishesReceiptDigest(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("isolated Docker supply fixture required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	docker.ensureImage(t, ctx, buildkit.NetworkImage)
	server := distributionFixture(t, ctx, docker)
	artifacts := t.TempDir()
	requireNoError(t, os.Chmod(artifacts, 0o700))
	host, err := buildkit.New(buildkit.Config{DockerPath: dockerPath, SocketPath: dockerSocket, ArtifactDir: artifacts,
		ResourcePrefix: cacheFixturePrefix(t, docker, "cn-rb"), Egress: buildkit.EgressConfig{
			DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")},
		}})
	requireNoError(t, err)
	commit := strings.Repeat("a", 40)
	githubTransport := buildGitHubTransport(t, commit)
	githubClient := github.New(githubTransport)
	source, jwt := github.Source{InstallationID: 12, RepositoryID: 34, Branch: "main"}, secretvalue.New([]byte("jwt.fixture"))
	defer jwt.Destroy()
	build := buildagent.Build{RepositoryID: source.RepositoryID, Branch: source.Branch, Commit: commit, Context: "service", Repository: server.URL + "/fixture/gc",
		Request: buildkit.Request{Trusted: true, Dockerfile: "Containerfile", Target: "fixture", CacheScope: fixtureCacheScope()}}
	if err := githubClient.WithBuildReadToken(ctx, source, "https://github.com/example/other", commit, jwt, func(secretvalue.Value) error {
		t.Fatal("a repository claim mismatch reached the build")
		return nil
	}); !errors.Is(err, github.ErrRepositoryClaim) || errcode.Of(err) != errcode.RUN002 {
		t.Fatalf("repository claim mismatch: %v", err)
	}
	var digest work.Digest
	requireNoError(t, githubClient.WithBuildReadToken(ctx, source, "https://github.com/example/approved", commit, jwt, func(token secretvalue.Value) error {
		build.SourceToken = token
		var err error
		digest, err = build.Run(ctx, githubread.New(githubTransport), host, distributionTransport(t, server))
		return err
	}))
	image, err := distributionClient(t, server).Resolve(ctx, "sha256:"+digest.String(), secretvalue.Value{})
	requireNoError(t, err)
	receipt := &workcodec.Receipt{ReceiptPhase: workcodec.Completed}
	workcodec.RecordVerifiedBuild(receipt, &work.VerifiedBuild{Source: work.ID{6}, Repository: "34", Ref: "refs/heads/main",
		Commit: commit, Image: digest, VerifiedAt: time.Now().UTC()})
	if digest == (work.Digest{}) || image.Digest != digest || !bytes.Equal(receipt.GetVerifiedGitBuild().GetImageDigest(), digest[:]) {
		t.Fatal("the published result did not reach the build receipt")
	}
	assertEmpty(t, artifacts)
}

func checkDistributionOCIProof(t *testing.T, ctx context.Context, client *registry.Client, job ports.SupplyJob) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	requireNoError(t, err)
	defer clear(private)
	verify := attestation.OCIKeys(func(org, registry work.ID, generation work.Generation) (ed25519.PublicKey, bool) {
		return public, org == job.Ref.Organization && registry == job.Source.Registry && generation == job.Source.RegistryGeneration
	})
	proof, err := attestation.VerifyPinned(ctx, client, job, secretvalue.Value{}, func(_ context.Context, image registry.PinnedImage) (ports.OCIApproval, error) {
		if image.Digest != job.Source.Image {
			t.Fatal("registry resolved a digest other than the approved build")
		}
		approval := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
		message, err := attestation.OCIApprovalMessage(job, approval.Platforms)
		if err != nil {
			return ports.OCIApproval{}, err
		}
		approval.Signature = ed25519.Sign(private, message)
		return approval, nil
	})
	requireNoError(t, err)
	requireNoError(t, verify.VerifyOCI(job, proof))
	job.Source.Image[0] ^= 1
	if err := verify.VerifyOCI(job, proof); err == nil {
		t.Fatal("signature for another digest was accepted")
	}
}

func newBuildGitHub(t *testing.T, commit string) *github.Client {
	t.Helper()
	return github.New(buildGitHubTransport(t, commit))
}

func buildGitHubTransport(t *testing.T, commit string) githubread.Call {
	t.Helper()
	tree := strings.Repeat("b", 40)
	files := map[string][]byte{"Containerfile": []byte("FROM scratch AS fixture\nCOPY asset.txt /asset.txt\n"), "asset.txt": []byte("approved build output")}
	content := make(map[string][]byte, len(files))
	var entries []map[string]any
	for name, data := range files {
		hash := sha1.New()
		fmt.Fprintf(hash, "blob %d\x00", len(data))
		hash.Write(data)
		sha := hex.EncodeToString(hash.Sum(nil))
		content[sha] = data
		entries = append(entries, map[string]any{"path": "service/" + name, "type": "blob", "mode": "100644", "sha": sha, "size": len(data)})
	}
	return bindMock(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := req.URL.Path
		want := "Bearer ghs_fixture"
		if key == "/app/installations/12/access_tokens" {
			want = "Bearer jwt.fixture"
		}
		if req.Header.Get("Authorization") != want {
			t.Error("GitHub credential crossed its request boundary")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch key {
		case "/app/installations/12/access_tokens":
			w.WriteHeader(http.StatusCreated)
			writeGitFixture(t, w, map[string]any{"token": "ghs_fixture", "expires_at": time.Now().Add(time.Minute),
				"permissions": map[string]string{"contents": "read"}})
		case "/installation/token":
			w.WriteHeader(http.StatusNoContent)
		case "/installation/repositories":
			writeGitFixture(t, w, map[string]any{"total_count": 1, "repositories": []map[string]any{
				{"id": 34, "full_name": "example/approved", "default_branch": "main"},
			}})
		case "/repos/example/approved/git/ref/heads/main":
			writeGitFixture(t, w, map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": commit}})
		case "/repos/example/approved/git/commits/" + commit:
			writeGitFixture(t, w, map[string]any{"sha": commit, "tree": map[string]string{"sha": tree}})
		case "/repos/example/approved/git/trees/" + tree:
			writeGitFixture(t, w, map[string]any{"sha": tree, "tree": entries})
		default:
			sha := strings.TrimPrefix(key, "/repos/example/approved/git/blobs/")
			if data, found := content[sha]; found {
				writeGitFixture(t, w, map[string]any{"sha": sha, "size": len(data), "encoding": "base64", "content": base64.StdEncoding.EncodeToString(data)})
			} else {
				t.Errorf("unexpected GitHub checkout request: %s", key)
				w.WriteHeader(http.StatusNotFound)
			}
		}
	}))
}

func writeGitFixture(t *testing.T, w http.ResponseWriter, body any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Error(err)
	}
}

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
