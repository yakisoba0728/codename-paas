package egress

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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
