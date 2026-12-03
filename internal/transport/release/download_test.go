package release

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestReleaseScopeAndBounds(t *testing.T) {
	var escaped atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repository/redirect":
			http.Redirect(w, r, "/external", http.StatusFound)
		case "/repository/chunked":
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("payload"))
		default:
			escaped.Store(true)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := New(server.URL + "/repository")
	if err != nil {
		t.Fatal(err)
	}
	client.http.Transport = server.Client().Transport
	for _, path := range []string{"/other", "/repository/../external", "/repository/%2E%2E/external", "/repository/chunked?key=secret"} {
		if _, _, err := client.GetRelease(t.Context(), server.URL+path, 32); err == nil {
			t.Fatalf("out-of-scope request: %s", path)
		}
	}
	if status, _, err := client.GetRelease(t.Context(), server.URL+"/repository/redirect", 32); status != http.StatusFound || err != nil {
		t.Fatalf("redirect handling: %d %v", status, err)
	}
	if _, _, err := client.GetRelease(t.Context(), server.URL+"/repository/chunked", 4); err == nil {
		t.Fatal("chunked body exceeded its bound")
	}
	if _, data, err := client.GetRelease(t.Context(), server.URL+"/repository/chunked", 32); string(data) != "payload" || err != nil || escaped.Load() {
		t.Fatalf("download or scope failed: %q %v", data, err)
	}
}
