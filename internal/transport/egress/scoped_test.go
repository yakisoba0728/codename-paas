package egress

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDownloadsStayInRepositoryScope(t *testing.T) {
	var escaped atomic.Bool
	client := serverClient(t, map[string]http.HandlerFunc{
		"/repository/redirect": redirectTo("/repository/payload", http.StatusFound),
		"/repository/payload": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "payload")
		},
		"/repository/large": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("x", maxBody+1))
		},
		"/": func(w http.ResponseWriter, r *http.Request) {
			escaped.Store(true)
			http.NotFound(w, r)
		},
	})
	fetch, err := Downloads(client, "https://example.com/repository")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"https://example.com/other", "https://example.com/repository/../other",
		"https://example.com/repository/%2E%2E/other", "https://other.example/repository/payload",
		"http://example.com/repository/payload", "https://example.com:8443/repository/payload",
	} {
		if _, _, err := fetch(t.Context(), raw, 32); !errors.Is(err, ErrDestination) {
			t.Errorf("out-of-scope download %s: %v", raw, err)
		}
	}
	for _, limit := range []int64{0, -1, maxDownload + 1} {
		if _, _, err := fetch(t.Context(), "https://example.com/repository/payload", limit); !errors.Is(err, ErrRequest) {
			t.Errorf("limit %d: %v", limit, err)
		}
	}
	if status, data, err := fetch(t.Context(), "https://example.com/repository/redirect", 32); status != http.StatusFound || data != nil || err != nil {
		t.Fatalf("redirect was followed: %d %q %v", status, data, err)
	}
	if _, _, err := fetch(t.Context(), "https://example.com/repository/payload", 4); !errors.Is(err, ErrResponseSize) {
		t.Fatalf("body exceeded its bound: %v", err)
	}
	if status, data, err := fetch(t.Context(), "https://example.com/repository/large", maxBody+1); status != http.StatusOK || len(data) != maxBody+1 || err != nil {
		t.Fatalf("artifact above the call default: %d %d %v", status, len(data), err)
	}
	if status, data, err := fetch(t.Context(), "https://example.com/repository/payload", 32); status != http.StatusOK || string(data) != "payload" || err != nil {
		t.Fatalf("download: %d %q %v", status, data, err)
	}
	if escaped.Load() {
		t.Fatal("a request left the repository scope")
	}
	if _, err := Downloads(client, "http://example.com/repository"); !errors.Is(err, ErrDestination) {
		t.Fatalf("plain HTTP repository approved: %v", err)
	}
}
