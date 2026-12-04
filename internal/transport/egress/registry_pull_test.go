package egress

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestRegistryRedirectRequiresApprovedOriginAndRepository(t *testing.T) {
	const root = "https://registry.example:5050/v2/team/image/"
	origin, err := url.Parse(root)
	if err != nil {
		t.Fatal(err)
	}
	first, err := http.NewRequestWithContext(t.Context(), http.MethodGet, root+"manifests/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	first.Header.Set("Authorization", "Bearer fixture")
	for _, test := range []struct {
		name, target string
		allowed      bool
	}{
		{"same-origin", root + "blobs/fixture", true},
		{"other-port", "https://registry.example:5051/v2/team/image/blobs/fixture", false},
		{"other-scheme", "http://registry.example:5050/v2/team/image/blobs/fixture", false},
		{"other-host", "https://other.example:5050/v2/team/image/blobs/fixture", false},
		{"other-repository", "https://registry.example:5050/v2/team/other/blobs/fixture", false},
		{"path-escape", root + "../other/blobs/fixture", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			next, err := http.NewRequestWithContext(t.Context(), http.MethodGet, test.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			next.Header = first.Header.Clone()
			err = registryRedirect(*origin)(next, []*http.Request{first})
			if (err == nil) != test.allowed || (next.Header.Get("Authorization") != "") != test.allowed {
				t.Fatal("registry redirect authorization did not match its scope")
			}
		})
	}
}

func TestRegistryArchiveVerifiesTheSelectedPlatformDescriptor(t *testing.T) {
	const repository = "/v2/team/image/"
	config := []byte(`{"os":"linux"}`)
	configDigest := registryDigest(sha256.Sum256(config))
	manifest, err := json.Marshal(registryManifest{SchemaVersion: 2, MediaType: ociManifestType,
		Config: registryDescriptor{Digest: configDigest, Size: int64(len(config))}})
	if err != nil {
		t.Fatal(err)
	}
	digest := registryDigest(sha256.Sum256(manifest))
	selected := registryDescriptor{MediaType: ociManifestType, Digest: digest, Size: int64(len(manifest)),
		Platform: &registryPlatform{OS: "linux", Architecture: runtime.GOARCH}}
	for _, tc := range []struct {
		name   string
		change func(*registryDescriptor)
		want   error
	}{
		{name: "verified platform"},
		{"descriptor size mismatch", func(d *registryDescriptor) { d.Size++ }, errRegistryImage},
		{"descriptor media mismatch", func(d *registryDescriptor) { d.MediaType = dockerManifestType }, errRegistryImage},
		{"unsupported platform", func(d *registryDescriptor) {
			d.Platform = &registryPlatform{OS: "windows", Architecture: runtime.GOARCH}
		}, errRegistryImage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := selected
			if tc.change != nil {
				tc.change(&candidate)
			}
			children := []registryDescriptor{{}, {MediaType: ociIndexType, Platform: selected.Platform}, candidate}
			index, err := json.Marshal(registryManifest{SchemaVersion: 2, MediaType: ociIndexType, Manifests: children})
			if err != nil {
				t.Fatal(err)
			}
			root := registryDigest(sha256.Sum256(index))
			server := registryArchiveServer(t, map[string]registryArchiveResponse{
				repository + "manifests/" + root:     {mediaType: ociIndexType, body: index},
				repository + "manifests/" + digest:   {mediaType: ociManifestType, body: manifest},
				repository + "blobs/" + configDigest: {mediaType: "application/octet-stream", body: config},
			})
			origin, err := url.Parse(server.URL + repository)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			archive := registryArchive{client: server.Client(), origin: *origin, authorization: []byte("Bearer fixture"),
				archive: tar.NewWriter(&output), remaining: 1024, written: make(map[string]int64)}
			if err := archive.write(t.Context(), "registry.example/team/image", root); !errors.Is(err, tc.want) {
				t.Fatalf("OCI archive error = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			assertRegistryArchiveContains(t, &output, configDigest, root, digest)
		})
	}
}

type registryArchiveResponse struct {
	mediaType string
	body      []byte
}

func registryArchiveServer(t *testing.T, files map[string]registryArchiveResponse) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		file, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", file.mediaType)
		_, _ = w.Write(file.body)
	}))
	t.Cleanup(server.Close)
	return server
}

func assertRegistryArchiveContains(t *testing.T, output io.Reader, digests ...string) {
	t.Helper()
	files := make(map[string]bool)
	archive := tar.NewReader(output)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		files[header.Name] = true
	}
	for _, digest := range digests {
		name := "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:")
		if !files[name] {
			t.Errorf("missing verified archive entry %s", name)
		}
	}
	if !files["index.json"] || !files["oci-layout"] {
		t.Fatal("the downloaded archive lacks OCI layout metadata")
	}
}

func TestRegistryRedirectPreservesCredentialForApprovedRepository(t *testing.T) {
	const repository = "/v2/team/image/"
	mux := http.NewServeMux()
	mux.HandleFunc(repository+"manifests/fixture", redirectTo(repository+"blobs/fixture", http.StatusFound))
	mux.HandleFunc(repository+"blobs/fixture", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL + repository)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	client.CheckRedirect = registryRedirect(*origin)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.String()+"manifests/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer fixture")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("approved registry redirect returned %d", response.StatusCode)
	}
}

func TestRegistryDownloadUsesApprovedDNS(t *testing.T) {
	var lookups, connections int
	client := &Client{
		lookup: func(_ context.Context, _, hostname string) ([]netip.Addr, error) {
			lookups++
			if hostname != "registry.example." {
				t.Errorf("unexpected lookup: %s", hostname)
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			connections++
			return nil, errors.New("unexpected connection")
		},
	}
	material := secretvalue.New([]byte("example-token"))
	defer material.Destroy()
	var archive bytes.Buffer
	err := client.WriteRegistryArchive(t.Context(), &archive, "registry.example/team/image@sha256:"+strings.Repeat("0", 64), material)
	if err == nil || lookups != 1 || connections != 0 || archive.Len() != 0 {
		t.Fatalf("download did not apply the approved DNS policy: lookups=%d connections=%d", lookups, connections)
	}
}
