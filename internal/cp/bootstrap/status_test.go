//go:build linux

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestStatusUsesLocalSocket(t *testing.T) {
	const payload = `{"phase":"Ready","access":{"accessProfile":"local","publicExposure":false}}`
	socket := filepath.Join(t.TempDir(), "status.sock")
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/bootstrap/status" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected status request")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, payload)
	})}
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Shutdown(context.WithoutCancel(t.Context()))
		if err := <-stopped; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	var stdout, stderr bytes.Buffer
	if exit := RunWithOutput(t.Context(), []string{"status", "--socket", socket}, &stdout, &stderr); exit != 0 {
		t.Fatalf("status exit %d: %s", exit, stderr.String())
	}
	if stdout.String() != payload+"\n" || stderr.Len() != 0 {
		t.Fatalf("unexpected status output %q, stderr %q", stdout.String(), stderr.String())
	}
}

func TestStatusRoutesSecretKeyChecks(t *testing.T) {
	t.Setenv(recipientsFile, filepath.Join(t.TempDir(), "missing.json"))
	var stdout, stderr bytes.Buffer
	code := RunWithOutput(t.Context(), []string{"status", "--secret-keys"}, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || stderr.String() != "secret recipients file is missing or invalid\n" {
		t.Fatalf("secret key status returned %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
}
