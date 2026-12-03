//go:build linux && integration

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/adapters/github"
	builderagent "github.com/codename-dev/codename/internal/builder/agent"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
)

// TestR6LabPreparation checks the fixture peers. It carries no advisory cell until
// the shipped API can bind a Git source and registry through the application spec.
func TestR6LabPreparation(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 to verify the private R6 lab")
	}
	ctx, cancel := context.WithTimeout(fixtureContext(t), 4*time.Minute)
	defer cancel()
	docker, err := client.New(client.WithHost("unix:///var/run/docker.sock"))
	require(t, err)
	t.Cleanup(func() { require(t, docker.Close()) })
	name := "cn-e2e-r6-" + strings.ToLower(rand.Text()[:10])
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, err := docker.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
		if !errdefs.IsNotFound(err) {
			t.Errorf("lab network removal unverified: %v", err)
		}
		filters := client.Filters{}.Add("label", "codename.example/e2e-lab="+name)
		list, err := docker.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: filters})
		if err != nil || len(list.Items) != 0 {
			t.Errorf("lab containers remaining: %d (list error: %v)", len(list.Items), err)
		}
		if !t.Failed() {
			t.Log("no lab containers, attached volumes or network remain")
		}
	})
	// Keep the bind-mounted Docker socket short even when the test name is long.
	dir, err := os.MkdirTemp("", "cn-e2e-r6-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(dir)) })
	lab := &labNetwork{t: t, docker: docker, name: name, dir: dir, hosts: map[string]netip.Addr{}}
	lab.authority()
	lab.subnet = lab.create(ctx)
	r := startR6Lab(ctx, lab)
	inspect, err := docker.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	require(t, err)
	if !inspect.Network.Internal {
		t.Fatal("lab network must be internal")
	}

	git := r.probeCall(githubread.APIOrigin, r.githubIP, "443")
	registry := r.probeCall(r.registryOrigin(), r.hosts["registry"], r6RegistryPort)
	r.wait(ctx, "GitHub TLS", func(ctx context.Context) bool {
		status, _, _, err := git(ctx, githubread.APIOrigin+"/ready", http.MethodGet, githubread.APIOrigin+"/ready", nil, nil)
		return err == nil && status == http.StatusNoContent
	})
	r.wait(ctx, "authenticated registry TLS", func(ctx context.Context) bool {
		probe := r.registryOrigin() + "/v2/"
		status, _, _, err := registry(ctx, probe, http.MethodGet, probe, nil, nil)
		return err == nil && status == http.StatusUnauthorized
	})
	t.Setenv("TMPDIR", r.builderDir)
	runR6FixtureBuild(t, ctx, r, git, registry)
}

func runR6FixtureBuild(t *testing.T, ctx context.Context, r *r6Lab, git, registry githubread.Call) {
	t.Helper()
	jwtIssuer, err := github.LoadAppToken(r6App, r.appKeyFile)
	require(t, err)
	jwt, err := jwtIssuer()
	require(t, err)
	defer jwt.Destroy()
	artifacts, err := os.MkdirTemp(r.builderDir, "artifacts-")
	require(t, err)
	host, err := buildkit.New(buildkit.Config{
		DockerPath: "/usr/bin/docker", SocketPath: r.builderSocket, ArtifactDir: artifacts,
		ResourcePrefix: "cn-r6-smoke-", CacheMaxMB: 32,
		Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"),
			Protected: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
	})
	require(t, err)
	source := github.Source{InstallationID: r6Install, RepositoryID: r6Repository, Branch: "main"}
	push := secretvalue.New([]byte(r6RegistryUser + ":" + r.registryPassword))
	defer push.Destroy()
	peer := githubread.New(git)
	err = github.New(git).WithBuildReadToken(ctx, source, "https://github.com/"+r6Repo, r6Commit, jwt, func(token secretvalue.Value) error {
		build := builderagent.Build{RepositoryID: r6Repository, Branch: source.Branch, Commit: r6Commit,
			Repository: r.registryOrigin() + "/" + r6RegistryRepo, SourceToken: token, Push: push,
			Request: buildkit.Request{Trusted: true, CacheScope: buildkit.CacheScope{
				Installation: newWorkID(t), Organization: newWorkID(t), Project: newWorkID(t),
				Environment: newWorkID(t), TrustGeneration: 1,
			}},
		}
		digest, err := build.Run(ctx, peer, host, registry)
		if err != nil {
			return err
		}
		if digest == (work.Digest{}) {
			t.Fatal("fixture build returned an empty digest")
		}
		manifest := r.registryOrigin() + "/v2/" + r6RegistryRepo + "/manifests/sha256:" + digest.String()
		basic := base64.StdEncoding.EncodeToString([]byte(r6RegistryUser + ":" + r.registryPassword))
		status, _, payload, err := registry(ctx, manifest, http.MethodGet, manifest, map[string][]string{
			"Accept":        {"application/vnd.oci.image.manifest.v1+json"},
			"Authorization": {"Basic " + basic},
		}, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK || sha256.Sum256(payload) != digest {
			t.Fatal("fixture registry digest differs from the BuildKit export")
		}
		if err := peer.Revoke(ctx, token); err != nil {
			return err
		}
		if _, err := peer.Repository(ctx, r6Repository, token); err == nil {
			t.Fatal("GitHub fixture accepted the revoked checkout token")
		}
		return nil
	})
	require(t, err)
	t.Log("scoped Git checkout, rootless BuildKit export, authenticated TLS registry digest and token revocation verified")
}
