//go:build linux && integration

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/adapters/github"
	builderagent "github.com/codename-dev/codename/internal/builder/agent"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
)

// TestR6LabPreparation checks the fixture peers from inside the isolated lab.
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
	lab := &labNetwork{t: t, docker: docker, name: name, dir: dir, labels: resourceLabels(name),
		addresses: map[string]netip.Addr{}}
	lab.authority()
	lab.subnet = lab.create(ctx)
	r := startR6Lab(ctx, lab)
	inspect, err := docker.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	require(t, err)
	if !inspect.Network.Internal {
		t.Fatal("lab network must be internal")
	}

	resultPath := filepath.Join(r.builderDir, "probe.log")
	require(t, os.WriteFile(resultPath, nil, 0o600))
	runSecrets.keep("lab registry password", []byte(r.registryPassword))
	passwordPath := filepath.Join(r.dir, "probe-password")
	require(t, os.WriteFile(passwordPath, []byte(r.registryPassword), 0o600))
	probe := r.startContainer(ctx, "probe", lab.subnet.Addr().Next().Next(), &container.Config{
		Image: buildkit.NetworkImage, Entrypoint: []string{"/bin/sh", "-c"},
		User: strconv.Itoa(os.Geteuid()) + ":" + strconv.Itoa(os.Getegid()),
		Cmd:  []string{`exec /fixture/probe -test.v -test.run=^TestR6LabProbe$ > "$TMPDIR/probe.log" 2>&1`},
		Env: []string{"CODENAME_E2E_R6_GITHUB_ADDRESS=" + r.githubIP.String(),
			"CODENAME_E2E_R6_REGISTRY_ADDRESS=" + r.hostAddress("registry").String(), "TMPDIR=" + r.builderDir},
	}, &container.HostConfig{Mounts: []mount.Mount{
		r6Bind(r.peerBinary, "/fixture/probe", true),
		r6Bind(filepath.Join(r.dir, "ca.pem"), "/fixture/ca.pem", true),
		r6Bind(r.appKeyFile, "/fixture/app.pem", true),
		r6Bind(passwordPath, "/fixture/password", true),
		r6Bind(r.builderDir, r.builderDir, false),
	}})
	wait := docker.ContainerWait(ctx, probe, client.ContainerWaitOptions{})
	select {
	case status := <-wait.Result:
		output, err := os.ReadFile(resultPath)
		require(t, err)
		if status.StatusCode != 0 || !strings.Contains(string(output), "--- PASS: TestR6LabProbe") {
			t.Fatalf("isolated lab probe exit %d: %s", status.StatusCode, redacted(output))
		}
		t.Log("scoped Git checkout, rootless BuildKit export, authenticated TLS registry digest and token revocation verified")
	case err := <-wait.Error:
		t.Fatalf("isolated lab probe wait: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestR6LabProbe(t *testing.T) {
	address := os.Getenv("CODENAME_E2E_R6_GITHUB_ADDRESS")
	if address == "" {
		t.Skip("probe for the isolated R6 lab")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	caPEM, err := os.ReadFile("/fixture/ca.pem")
	require(t, err)
	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("isolated lab CA missing")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	require(t, err)
	gitAddress, err := netip.ParseAddr(address)
	require(t, err)
	registryAddress, err := netip.ParseAddr(os.Getenv("CODENAME_E2E_R6_REGISTRY_ADDRESS"))
	require(t, err)
	password, err := os.ReadFile("/fixture/password")
	require(t, err)
	defer clear(password)
	builderDir := os.TempDir()
	r := &r6Lab{
		labNetwork: &labNetwork{t: t, ca: ca},
		appKeyFile: "/fixture/app.pem", registryPassword: string(password), builderDir: builderDir,
		builderSocket: filepath.Join(builderDir, "docker.sock"),
	}
	git := r.probeCall(githubread.APIOrigin, gitAddress, "443")
	registry := r.probeCall(r.registryOrigin(), registryAddress, r6RegistryPort)
	r.wait(ctx, "GitHub TLS", func(ctx context.Context) bool {
		status, _, _, err := git(ctx, githubread.APIOrigin+"/ready", http.MethodGet, githubread.APIOrigin+"/ready", nil, nil)
		return err == nil && status == http.StatusNoContent
	})
	r.wait(ctx, "authenticated registry TLS", func(ctx context.Context) bool {
		probe := r.registryOrigin() + "/v2/"
		status, _, _, err := registry(ctx, probe, http.MethodGet, probe, nil, nil)
		return err == nil && status == http.StatusUnauthorized
	})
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
		DockerPath: "/usr/local/bin/docker", SocketPath: r.builderSocket, ArtifactDir: artifacts,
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
