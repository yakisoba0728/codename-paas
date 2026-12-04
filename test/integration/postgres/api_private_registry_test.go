//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const fixtureRegistryOrigin = "https://private-registry.example.test"
const fixtureRepository = "supply/private"

type authenticatedRegistry struct {
	server   *httptest.Server
	password string
	digest   work.Digest
	inspect  cpipc.RegistryInspector
	calls    atomic.Int32
	denials  atomic.Int32
}

func startAuthenticatedRegistry(t *testing.T) *authenticatedRegistry {
	t.Helper()
	baseURL, password := testkit.AuthenticatedRegistry(t)
	target, err := url.Parse(baseURL)
	require(t, err)
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	t.Cleanup(proxy.Close)
	fixture := &authenticatedRegistry{server: proxy, password: password}
	fixture.waitUnauthorized(t, t.Context())
	fixture.digest = fixture.publish(t, t.Context())
	return fixture
}

func (f *authenticatedRegistry) waitUnauthorized(t *testing.T, ctx context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		response, err := f.request(ctx, http.MethodGet, "/v2/", "", "", nil)
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusUnauthorized && strings.HasPrefix(response.Header.Get("WWW-Authenticate"), "Basic ") {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("registry did not challenge anonymous requests")
		case <-ticker.C:
		}
	}
}

func (f *authenticatedRegistry) publish(t *testing.T, ctx context.Context) work.Digest {
	t.Helper()
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	configDigest := work.Digest(sha256.Sum256(config))
	prefix := "/v2/" + fixtureRepository
	upload := f.publishRequest(t, ctx, http.MethodPost, prefix+"/blobs/uploads/", "", nil, http.StatusAccepted)
	location, err := url.Parse(upload.Get("Location"))
	require(t, err)
	query := location.Query()
	query.Set("digest", "sha256:"+configDigest.String())
	asset := location.EscapedPath() + "?" + query.Encode()
	f.publishRequest(t, ctx, http.MethodPut, asset, "application/octet-stream", config, http.StatusCreated)
	const mediaType = "application/vnd.oci.image.manifest.v1+json"
	manifest, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": mediaType, "layers": []any{},
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "size": len(config),
			"digest": "sha256:" + configDigest.String()},
	})
	require(t, err)
	digest := work.Digest(sha256.Sum256(manifest))
	f.publishRequest(t, ctx, http.MethodPut, prefix+"/manifests/sha256:"+digest.String(), mediaType, manifest, http.StatusCreated)
	return digest
}

func (f *authenticatedRegistry) publishRequest(t *testing.T, ctx context.Context, method, path, mediaType string, body []byte, status int) http.Header {
	t.Helper()
	response, err := f.request(ctx, method, path, mediaType, f.password, body)
	require(t, err)
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != status {
		t.Fatalf("registry fixture publishing status %d, want %d", response.StatusCode, status)
	}
	return response.Header
}

func (f *authenticatedRegistry) request(ctx context.Context, method, path, mediaType, password string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, f.server.URL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if password != "" {
		request.SetBasicAuth("fixture", password)
	}
	if mediaType != "" {
		request.Header.Set("Content-Type", mediaType)
	}
	return f.server.Client().Do(request)
}

func (f *authenticatedRegistry) Do(ctx context.Context, destination ports.ApprovedDestination, in ports.BoundedRequest) (ports.BoundedResponse, error) {
	address, err := destination.ResolveURL(in.URL)
	if err != nil || address.Host != "private-registry.example.test" || in.FollowRedirects ||
		in.Method != http.MethodGet || !strings.HasPrefix(address.Path, "/v2/"+fixtureRepository+"/") {
		return ports.BoundedResponse{}, ports.ErrDestination
	}
	f.calls.Add(1)
	request, err := http.NewRequestWithContext(ctx, in.Method, f.server.URL+address.EscapedPath(), nil)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	request.Header = http.Header(in.Header).Clone()
	defer request.Header.Del("Authorization")
	client := *f.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		return ports.BoundedResponse{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusUnauthorized {
		f.denials.Add(1)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return ports.BoundedResponse{Status: response.StatusCode, Header: response.Header, Body: body}, err
}

func (f *supplyFixture) checkPrivateArtifact(t *testing.T, registry *authenticatedRegistry) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	// The fixture has completed the installation trust gate before worker access.
	f.exec(t, `UPDATE codename.installations SET issuance_locked=false WHERE id=$1`, f.installation.String())
	credential := "fixture:" + registry.password
	version := f.createPullVersion(t, "PRIVATE_REGISTRY_PULL", credential)
	registryID := f.configurePrivateArtifact(t, version)
	input := server.ArtifactPlan{RegistryRef: server.UID(registryID), Digest: "sha256:" + registry.digest.String(), BaseGeneration: 2}
	path := f.envPath + "/applications/" + f.app.String() + "/artifacts/plan"
	plan := f.plan(t, path, input)
	f.apply(t, plan, map[string]string{}, "")
	var page server.ArtifactPage
	f.call(t, false, "GET", f.envPath+"/artifacts", f.bearer, nil, 200, &page)
	if !containsArtifact(page, input.Digest) || registry.calls.Load() < 2 {
		t.Fatal("worker did not verify the pinned manifest and image config through authentication")
	}
	f.checkPrivateWorkerScope(t, registry, registryID, version)
	wrongCredential := "fixture:" + rand.Text()
	badVersion := f.createPullVersion(t, "BAD_REGISTRY_PULL", wrongCredential)
	f.setPrivateRegistry(t, badVersion, 1)
	response := f.send(f.ctx, false, "POST", path, f.bearer, input, map[string]string{"Idempotency-Key": rand.Text()})
	require(t, response.err)
	if response.status != http.StatusUnprocessableEntity || registry.denials.Load() != 1 {
		t.Fatalf("wrong registry password returned HTTP %d", response.status)
	}
	f.assertRegistryCredentialAbsent(t, credential, response.body, logs.Bytes())
	f.assertRegistryCredentialAbsent(t, wrongCredential, response.body, logs.Bytes())
	f.checkRevokedPull(t, registry, registryID, badVersion)
	t.Log("authenticated manifest and configuration verified by Worker; revoked and out-of-scope credentials produced zero registry calls")
}

func (f *supplyFixture) checkRevokedPull(t *testing.T, registry *authenticatedRegistry, registryID, version work.ID) {
	t.Helper()
	f.exec(t, `UPDATE codename.secret_versions SET revoked_at=now() WHERE org_id=$1 AND id=$2`, f.org.String(), version.String())
	before := registry.calls.Load()
	in := ports.RegistryInspection{Scope: model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org,
		ProjectID: f.project, EnvironmentID: f.environment}, Application: f.app, Registry: registryID, PullVersion: version,
		ApplicationGeneration: 2, RegistryGeneration: 2, TrustGeneration: 1, Digest: registry.digest}
	if _, err := registry.inspect(f.ctx, in); !errors.Is(err, cpipc.ErrDenied) || registry.calls.Load() != before {
		t.Fatal("revoked pull credential reached the registry")
	}
}

func containsArtifact(page server.ArtifactPage, digest string) bool {
	for _, item := range page.Items {
		if item.Spec.Digest == digest && len(item.Spec.Platforms) == 1 && item.Spec.Platforms[0] == "linux/amd64" {
			return true
		}
	}
	return false
}

func (f *supplyFixture) checkPrivateWorkerScope(t *testing.T, registry *authenticatedRegistry, registryID, version work.ID) {
	t.Helper()
	in := ports.RegistryInspection{Scope: model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org,
		ProjectID: f.project, EnvironmentID: f.environment}, Application: f.app, Registry: registryID, PullVersion: version,
		ApplicationGeneration: 2, RegistryGeneration: 1, TrustGeneration: 1, Digest: registry.digest}
	for _, change := range []func(*ports.RegistryInspection){
		func(v *ports.RegistryInspection) { v.Scope.OrganizationID = f.other },
		func(v *ports.RegistryInspection) { v.PullVersion = newFixtureID(t) },
		func(v *ports.RegistryInspection) { v.RegistryGeneration++ },
		func(v *ports.RegistryInspection) { v.TrustGeneration++ },
	} {
		altered := in
		change(&altered)
		before := registry.calls.Load()
		if _, err := registry.inspect(f.ctx, altered); !errors.Is(err, cpipc.ErrDenied) || registry.calls.Load() != before {
			t.Fatal("mismatched worker scope reached the registry")
		}
	}
}

func (f *supplyFixture) createPullVersion(t *testing.T, key, credential string) work.ID {
	t.Helper()
	plan := f.plan(t, f.orgPath+"/secret-refs/value/plan",
		server.ScopedSecretValuePlan{Key: key, Purpose: "registry-pull", Value: &credential})
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	f.applyHumanPlan(t, f.admin, scope, f.bearer, plan, f.supplyStepUp)
	return work.ID(plan.Metadata.Uid)
}

func (f *supplyFixture) configurePrivateArtifact(t *testing.T, version work.ID) work.ID {
	t.Helper()
	f.setPrivateRegistry(t, version, 0)
	var id work.ID
	require(t, f.admin.QueryRow(f.ctx, `SELECT id::text FROM codename.registry_accounts WHERE org_id=$1 AND name='private-fixture'`,
		f.org.String()).Scan((*stringID)(&id)))
	f.exec(t, `UPDATE codename.applications SET registry_id=$3, generation=2 WHERE org_id=$1 AND id=$2`,
		f.org.String(), f.app.String(), id.String())
	return id
}

func (f *supplyFixture) setPrivateRegistry(t *testing.T, version work.ID, generation int) {
	t.Helper()
	f.apply(t, f.plan(t, f.orgPath+"/registries/plan", server.RegistryPlan{
		Name: "private-fixture", Origin: fixtureRegistryOrigin, Repository: fixtureRepository,
		PullCredentialRef: new(server.UID(version)), BaseGeneration: generation,
	}), map[string]string{}, "")
}

func (f *supplyFixture) assertRegistryCredentialAbsent(t *testing.T, canary string, surfaces ...[]byte) {
	t.Helper()
	var persisted string
	require(t, f.admin.QueryRow(f.ctx, `SELECT
 (SELECT jsonb_agg(typed_input || jsonb_build_object('diff',sanitized_diff))::text FROM codename.change_plans WHERE org_id=$1) ||
 (SELECT coalesce(jsonb_agg(safe_fields), '[]')::text FROM codename.audit_events WHERE org_id=$1)`,
		f.org.String()).Scan(&persisted))
	for _, surface := range append(surfaces, []byte(persisted)) {
		output := string(surface)
		if strings.Contains(output, canary) || strings.Contains(output, base64.StdEncoding.EncodeToString([]byte(canary))) {
			t.Fatal("registry pull credential escaped into an observable surface")
		}
	}
}
