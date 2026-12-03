package supply_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type handlerEgress struct{ handler http.Handler }

func (mock handlerEgress) Do(ctx context.Context, _ egress.ApprovedDestination, input egress.BoundedRequest) (egress.BoundedResponse, error) {
	request := httptest.NewRequestWithContext(ctx, input.Method, input.URL, bytes.NewReader(input.Body))
	request.Header = http.Header(input.Header).Clone()
	record := httptest.NewRecorder()
	mock.handler.ServeHTTP(record, request)
	return egress.BoundedResponse{Status: record.Code, Body: record.Body.Bytes(), Header: record.Header()}, nil
}

func bindMock(handler http.Handler) func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
	return egress.Scoped(handlerEgress{handler: handler}, false)
}

const (
	repoPath    = "/repos/acme/demo"
	branchPath  = repoPath + "/git/ref/heads/release/v1"
	tip         = "cccccccccccccccccccccccccccccccccccccccc"
	ancestor    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	foreign     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	expectedTag = `W/"head-tag"`
)

type githubFixture struct {
	tokenCalls, repoCalls                  atomic.Int32
	invalidScope, expired, wrongRepository atomic.Bool
}

func (fixture *githubFixture) serveToken(t *testing.T, w http.ResponseWriter, r *http.Request) {
	fixture.tokenCalls.Add(1)
	if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer jwt.fixture" ||
		r.Header.Get("X-GitHub-Api-Version") == "" {
		t.Error("unexpected installation token request")
	}
	var req struct {
		Repositories []int64 `json:"repository_ids"`
		Permissions  map[string]string
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Repositories) != 1 ||
		req.Repositories[0] != 34 || len(req.Permissions) != 1 || req.Permissions["contents"] != "read" {
		t.Errorf("invalid installation token scope: %+v", req)
	}
	permission := "read"
	if fixture.invalidScope.Load() {
		permission = "write"
	}
	expiresAt := time.Now().Add(55 * time.Minute)
	if fixture.expired.Load() {
		expiresAt = time.Now().Add(-time.Second)
	}
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, `{"token":"ghs_fixture","expires_at":%q,"permissions":{"contents":%q,"metadata":"read"},"repositories":[{"id":34}]}`,
		expiresAt.Format(time.RFC3339), permission)
}

func (fixture *githubFixture) handler(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != "api.github.com" {
		t.Errorf("unexpected API host %s", r.URL.Host)
	}
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/app/installations/12/access_tokens" {
		fixture.serveToken(t, w, r)
		return
	}
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer ghs_fixture" {
		t.Error("unexpected repository credential")
	}
	switch r.URL.Path {
	case "/installation/repositories":
		if r.URL.Query().Get("per_page") != "2" {
			t.Error("repository list was unbounded")
		}
		fixture.repoCalls.Add(1)
		id := 34
		if fixture.wrongRepository.Load() {
			id = 35
		}
		_, _ = fmt.Fprintf(w, `{"total_count":1,"repositories":[{"id":%d,"full_name":"acme/demo","default_branch":"main","private":true}]}`, id)
	case branchPath:
		if r.Header.Get("If-None-Match") == expectedTag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", expectedTag)
		_, _ = fmt.Fprintf(w, `{"ref":"refs/heads/release/v1","object":{"type":"commit","sha":%q}}`, tip)
	case repoPath + "/compare/" + tip + "..." + ancestor:
		if r.URL.Query().Get("per_page") != "1" {
			t.Error("commit comparison was unbounded")
		}
		_, _ = fmt.Fprintf(w, `{"status":"behind","merge_base_commit":{"sha":%q}}`, ancestor)
	case repoPath + "/compare/" + tip + "..." + foreign:
		_, _ = fmt.Fprintf(w, `{"status":"diverged","merge_base_commit":{"sha":%q}}`, ancestor)
	default:
		t.Errorf("unexpected API endpoint %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestGitHubPollAndCommitVerification(t *testing.T) {
	t.Parallel()
	fixture := new(githubFixture)
	var repositoryChecked, lookupArrived time.Time
	client := github.New(bindMock(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == branchPath {
			lookupArrived = time.Now()
		}
		fixture.handler(t, w, r)
		if r.URL.Path == "/installation/repositories" {
			repositoryChecked = time.Now()
		}
	})))
	checkLookupStart := func(started time.Time) {
		t.Helper()
		if started.Before(repositoryChecked) || started.After(lookupArrived) {
			t.Fatalf("head lookup started at %v, outside [%v, %v]", started, repositoryChecked, lookupArrived)
		}
	}
	source := github.Source{Branch: "release/v1", InstallationID: 12, RepositoryID: 34}
	jwt := secretvalue.New([]byte("jwt.fixture"))
	t.Cleanup(jwt.Destroy)
	ctx := t.Context()
	repo, err := client.Repository(ctx, source, jwt)
	if err != nil || repo.ID != 34 || !repo.Private || repo.DefaultBranch != "main" {
		t.Fatalf("repository: %+v, %v", repo, err)
	}
	poll, err := client.Poll(ctx, source, jwt, "")
	if err != nil || poll.Commit != tip || poll.ETag != expectedTag || poll.NotModified {
		t.Fatalf("poll: %+v, %v", poll, err)
	}
	checkLookupStart(poll.LookupStartedAt)
	head, err := client.Head(ctx, source, jwt)
	if err != nil || head != tip {
		t.Fatalf("unconditional head: %s, %v", head, err)
	}
	unchanged, err := client.Poll(ctx, source, jwt, poll.ETag)
	if err != nil || !unchanged.NotModified || unchanged.Commit != "" || unchanged.ETag != poll.ETag {
		t.Fatalf("conditional poll: %+v, %v", unchanged, err)
	}
	checkLookupStart(unchanged.LookupStartedAt)
	for _, sha := range []string{tip, ancestor} {
		if err := client.VerifyCommit(ctx, source, jwt, sha); err != nil {
			t.Fatalf("approved commit %s: %v", sha, err)
		}
	}
	if err := client.VerifyCommit(ctx, source, jwt, foreign); !errors.Is(err, github.ErrCommit) {
		t.Fatalf("foreign commit: %v", err)
	}
	t.Run("rejects a ref that escapes the approval", func(t *testing.T) {
		testInvalidGitRef(t, client, fixture, source, jwt)
	})
	t.Run("binds identity and scope for every token", func(t *testing.T) {
		testGitHubToken(t, client, fixture, source, jwt)
	})
}

func testInvalidGitRef(t *testing.T, client *github.Client, fixture *githubFixture, source github.Source, jwt secretvalue.Value) {
	t.Helper()
	ctx := t.Context()
	before := fixture.tokenCalls.Load()
	invalid := source
	invalid.Branch = "a/../b"
	if _, err := client.Poll(ctx, invalid, jwt, ""); !errors.Is(err, github.ErrInput) || fixture.tokenCalls.Load() != before {
		t.Fatalf("invalid ref reached provider: %v", err)
	}
}

func testGitHubToken(t *testing.T, client *github.Client, fixture *githubFixture, source github.Source, jwt secretvalue.Value) {
	t.Helper()
	ctx := t.Context()
	fixture.wrongRepository.Store(true)
	if _, err := client.Poll(ctx, source, jwt, ""); !errors.Is(err, github.ErrResponse) {
		t.Fatalf("repository ID mismatch: %v", err)
	}
	fixture.wrongRepository.Store(false)

	var lent secretvalue.Value
	if err := client.WithReadToken(ctx, source, jwt, func(token secretvalue.Value, _ time.Time) error {
		lent = token
		return token.Reveal(func(data []byte) error {
			if string(data) != "ghs_fixture" {
				t.Fatal("wrong installation token")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := lent.Reveal(func([]byte) error { return nil }); !errors.Is(err, secretvalue.ErrUnavailable) {
		t.Fatalf("installation token survived its callback: %v", err)
	}
	metadataBefore := fixture.repoCalls.Load()
	fixture.invalidScope.Store(true)
	if _, err := client.Poll(ctx, source, jwt, ""); !errors.Is(err, github.ErrResponse) || metadataBefore != fixture.repoCalls.Load() {
		t.Fatalf("over-scoped token reached repository: %v", err)
	}
	fixture.invalidScope.Store(false)
	fixture.expired.Store(true)
	if _, err := client.Poll(ctx, source, jwt, ""); !errors.Is(err, github.ErrResponse) || metadataBefore != fixture.repoCalls.Load() {
		t.Fatalf("expired token reached repository: %v", err)
	}
}

const (
	registryPrefix = "/v2/library/example/manifests/"
	mediaType      = "application/vnd.oci.image.manifest.v1+json"
	manifest       = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}`
)

type registryFixture struct {
	digest                         string
	omitHEAD, corruptHEAD, missing atomic.Bool
}

func (fixture *registryFixture) handler(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(r.Header.Get("Accept"), mediaType) || r.Header.Get("Authorization") != "Bearer fixture" {
		t.Error("registry request lost negotiation or authorization")
	}
	switch r.URL.Path {
	case registryPrefix + "stable", registryPrefix + fixture.digest, registryPrefix + "incorrect":
	default:
		t.Errorf("unexpected registry path %s", r.URL.Path)
	}
	if r.Method == http.MethodHead && r.URL.Path != registryPrefix+fixture.digest {
		t.Error("existence check sent a mutable reference")
	}
	if fixture.missing.Load() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.URL.Path == registryPrefix+"incorrect" || (r.Method == http.MethodHead && fixture.corruptHEAD.Load()) {
		w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
	} else if r.Method != http.MethodHead || !fixture.omitHEAD.Load() {
		w.Header().Set("Docker-Content-Digest", fixture.digest)
	}
	w.Header().Set("Content-Type", mediaType)
	if r.Method == http.MethodGet {
		_, _ = fmt.Fprint(w, manifest)
	}
}

func TestOCIRegistryPinsManifest(t *testing.T) {
	t.Parallel()
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest)))
	fixture := &registryFixture{digest: digest}
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.handler(t, w, r)
	})
	client, err := registry.New("https://registry.example", "library/example", bindMock(mux))
	if err != nil {
		t.Fatal(err)
	}
	bearer := secretvalue.New([]byte("fixture"))
	t.Cleanup(bearer.Destroy)
	pinned, err := client.Resolve(t.Context(), "stable", bearer)
	if err != nil || pinned.String() != "registry.example/library/example@"+digest {
		t.Fatalf("pin: %s, %v", pinned, err)
	}
	for _, omit := range []bool{false, true} {
		fixture.omitHEAD.Store(omit)
		if exists, err := client.Exists(t.Context(), pinned, bearer); err != nil || !exists {
			t.Fatalf("digest existence with omitHEAD=%t: %t, %v", omit, exists, err)
		}
	}
	fixture.corruptHEAD.Store(true)
	if _, err := client.Exists(t.Context(), pinned, bearer); !errors.Is(err, registry.ErrManifest) {
		t.Fatalf("unexpected digest on HEAD: %v", err)
	}
	if _, err := client.Resolve(t.Context(), "incorrect", bearer); !errors.Is(err, registry.ErrManifest) {
		t.Fatalf("mismatching manifest digest: %v", err)
	}
	fixture.missing.Store(true)
	if exists, err := client.Exists(t.Context(), pinned, bearer); err != nil || exists {
		t.Fatalf("missing digest: %t, %v", exists, err)
	}
	if _, err := client.Resolve(t.Context(), "../other", bearer); !errors.Is(err, registry.ErrReference) {
		t.Fatalf("invalid tag: %v", err)
	}
}

func TestBoundEgressRejectsScopeEscape(t *testing.T) {
	t.Parallel()
	call := egress.Scoped(egress.New(), false)
	if _, _, _, err := call(t.Context(), "https://api.github.com/repos/acme/demo", http.MethodGet,
		"https://api.github.com/repos/acme/other", nil, nil); !errors.Is(err, egress.ErrDestination) {
		t.Fatalf("scope escape: %v", err)
	}
}

func TestOCIRegistryVerifiesPlatformEvidence(t *testing.T) {
	t.Parallel()
	const config = `{"os":"linux","architecture":"arm64"}`
	configDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(config)))
	manifestBody := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q},"layers":[]}`, configDigest)
	idxBody := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"digest":%q,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifestBody))))
	for _, fixture := range []struct {
		name, mediaType, body, blob, want string
	}{
		{"manifest", "application/vnd.oci.image.manifest.v1+json", manifestBody, config, "linux/arm64"},
		{"index", "application/vnd.oci.image.index.v1+json", idxBody, "", "linux/amd64"},
		{"substituted config", "application/vnd.oci.image.manifest.v1+json", manifestBody, `{"os":"linux","architecture":"amd64"}`, ""},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			digest := sha256.Sum256([]byte(fixture.body))
			manifestPath := fmt.Sprintf("/v2/library/example/manifests/sha256:%x", digest)
			mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case manifestPath:
					w.Header().Set("Content-Type", fixture.mediaType)
					_, _ = fmt.Fprint(w, fixture.body)
				case "/v2/library/example/blobs/" + configDigest:
					_, _ = fmt.Fprint(w, fixture.blob)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			})
			client, err := registry.New("https://registry.example", "library/example", bindMock(mux))
			if err != nil {
				t.Fatal(err)
			}
			platforms, err := client.Platforms(t.Context(), digest, secretvalue.Value{})
			if fixture.want == "" {
				if !errors.Is(err, registry.ErrManifest) {
					t.Fatalf("substituted config was not rejected: %v", err)
				}
				return
			}
			if err != nil || len(platforms) != 1 || platforms[0] != fixture.want {
				t.Fatalf("platforms = %v, error = %v", platforms, err)
			}
		})
	}
}
