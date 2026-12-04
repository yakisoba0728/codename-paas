//go:build integration

package supply_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const distributionImage = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"

func TestRegistryGCDeletesOnlyUnprotectedManifest(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("requires the isolated Docker supply fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	server := distributionFixture(t, ctx, newDockerLab(t))
	httpClient := server.Client()
	keep := publishRegistryManifest(t, ctx, httpClient, server.URL, "protected")
	remove := publishRegistryManifest(t, ctx, httpClient, server.URL, "collectible")
	client := distributionClient(t, server)
	gc := rollout.ImageGC{
		Store: protectedRegistryDigest{keep}, Registry: registry.Deleter{Client: client},
		Candidates: func(context.Context) ([]work.Digest, error) { return []work.Digest{keep, remove}, nil },
	}
	for range 2 {
		if err := gc.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	repository := strings.TrimPrefix(server.URL, "https://") + "/fixture/gc"
	for digest, want := range map[work.Digest]bool{keep: true, remove: false} {
		present, err := client.Exists(ctx, registry.PinnedImage{Repository: repository, Digest: digest}, secretvalue.Value{})
		if err != nil || present != want {
			t.Fatalf("manifest %s present=%t, want %t: %v", digest, present, want, err)
		}
	}
	t.Log("real OCI registry returned the protected manifest and no longer served the collected digest after replay")
}

type protectedRegistryDigest struct{ digest work.Digest }

func (s protectedRegistryDigest) WithDigest(ctx context.Context, _ work.Digest, apply func(context.Context, rollout.ImageReferences) error) error {
	return apply(ctx, rollout.ImageReferences{InUse: []work.Digest{s.digest}})
}

func waitRegistry(t *testing.T, ctx context.Context, client *http.Client, address string) {
	t.Helper()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/v2/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}

func publishRegistryManifest(t *testing.T, ctx context.Context, client *http.Client, address, tag string) work.Digest {
	t.Helper()
	repository := address + "/v2/fixture/gc"
	config := []byte(`{"architecture":"amd64","os":"linux","config":{"Labels":{"fixture":"` + tag + `"}},"rootfs":{"type":"layers","diff_ids":[]}}`)
	configDigest := sha256.Sum256(config)
	upload := registryTestRequest(t, ctx, client, http.MethodPost, repository+"/blobs/uploads/", "", nil, http.StatusAccepted)
	location, err := url.Parse(upload.Get("Location"))
	if err != nil || !strings.HasPrefix(location.Path, "/v2/fixture/gc/blobs/uploads/") {
		t.Fatalf("unexpected upload location: %v", err)
	}
	query := location.Query()
	query.Set("digest", "sha256:"+work.Digest(configDigest).String())
	asset := address + location.Path + "?" + query.Encode()
	registryTestRequest(t, ctx, client, http.MethodPut, asset, "application/octet-stream", config, http.StatusCreated)
	const mediaType = "application/vnd.oci.image.manifest.v1+json"
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": mediaType, "layers": []any{},
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "size": len(config),
			"digest": "sha256:" + work.Digest(configDigest).String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	registryTestRequest(t, ctx, client, http.MethodPut, repository+"/manifests/"+tag, mediaType, manifest, http.StatusCreated)
	return sha256.Sum256(manifest)
}

func registryTestRequest(t *testing.T, ctx context.Context, client *http.Client,
	method, url, contentType string, body []byte, status int) http.Header {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != status {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.Fatalf("registry %s status %d, want %d: %s", method, resp.StatusCode, status, data)
	}
	return resp.Header
}

func distributionFixture(t *testing.T, ctx context.Context, docker dockerLab) *httptest.Server {
	t.Helper()
	docker.ensureImage(t, ctx, distributionImage)
	id := docker.must(t, ctx, "container", "run", "--detach", "--pull=never", "--name=cn-build-registry-"+strings.ToLower(rand.Text()), "--publish=127.0.0.1::5000",
		"--env=REGISTRY_STORAGE_DELETE_ENABLED=true", "--env=REGISTRY_HTTP_RELATIVEURLS=true", distributionImage)
	t.Cleanup(func() { docker.must(t, context.WithoutCancel(ctx), "container", "rm", "--force", "--volumes", id) })
	endpoint := "http://" + docker.must(t, ctx, "container", "port", id, "5000/tcp")
	origin, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(origin))
	t.Cleanup(server.Close)
	httpClient := server.Client()
	waitRegistry(t, ctx, httpClient, server.URL)
	return server
}

func distributionClient(t *testing.T, server *httptest.Server) *registry.Client {
	t.Helper()
	client, err := registry.New(server.URL, "fixture/gc", distributionTransport(t, server))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func distributionTransport(t *testing.T, server *httptest.Server) func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
	httpClient := server.Client()
	repository := server.URL + "/v2/fixture/gc"
	return func(ctx context.Context, scope, method, address string,
		headers map[string][]string, body []byte) (int, map[string][]string, []byte, error) {
		if scope != repository || !strings.HasPrefix(address, repository+"/") {
			t.Errorf("registry request left approved repository: %s", address)
		}
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header = headers
		resp, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, resp.Header, data, err
	}
}
