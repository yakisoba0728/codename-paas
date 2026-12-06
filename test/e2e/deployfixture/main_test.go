//go:build linux && integration

// deployfixture serves an HTTP workload and checks its own readiness for Docker.
package deployfixture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestServeWorkload(t *testing.T) {
	if os.Getenv("CN_E2E_DEPLOY_FIXTURE") != "1" {
		t.Skip("HTTP workload for the deploy fixture")
	}
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	variant := os.Getenv("CN_E2E_DEPLOY_VARIANT")
	if variant == "unready" {
		// Keep the candidate running without a listener so the default port probe also fails.
		<-ctx.Done()
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Codename-Fixture-Variant", variant)
		w.Header().Set("X-Codename-Fixture-Instance", os.Getenv("HOSTNAME"))
		_, _ = io.WriteString(w, "codename deploy fixture\n")
	})
	mux.Handle("GET /ws", websocket.Handler(func(conn *websocket.Conn) {
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.MaxPayloadBytes = 1024
		var message string
		if websocket.Message.Receive(conn, &message) == nil {
			_ = websocket.Message.Send(conn, message)
		}
	}))
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	result := make(chan error, 1)
	go func() { result <- server.ListenAndServe() }()
	select {
	case err := <-result:
		t.Fatal(err)
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInspectWorkloadSecret(t *testing.T) {
	key := os.Getenv("CN_E2E_SECRET_PROBE_NAME")
	if key == "" {
		t.Skip("secret observation runs inside a deployed fixture workload")
	}
	path := "/run/secrets/" + key
	if os.Getenv(key+"_FILE") != "" && os.Getenv(key+"_FILE") != path {
		t.Fatal("unexpected secret file path")
	}
	value, err := os.ReadFile(path)
	defer clear(value)
	if os.Getenv("CN_E2E_SECRET_PROBE_RESULT") == "absent" {
		if !errors.Is(err, os.ErrNotExist) || os.Getenv(key+"_FILE") != "" || os.Getenv(key) != "" {
			t.Fatal("the previous secret is still present")
		}
		environ, err := workloadEnvironment()
		if err != nil {
			t.Fatal("could not observe the app process environment after secret revocation")
		}
		defer clear(environ)
		for _, entry := range bytes.Split(environ, []byte{0}) {
			if bytes.HasPrefix(entry, []byte(key+"=")) || bytes.HasPrefix(entry, []byte(key+"_FILE=")) {
				t.Fatal("the app environment still refers to the revoked secret")
			}
		}
		return
	}
	compat := os.Getenv("CN_E2E_SECRET_PROBE_MODE") == "compat"
	expectedPath := path
	if compat {
		expectedPath = ""
	}
	if err != nil || os.Getenv(key+"_FILE") != expectedPath || os.Getenv(key) != "" ||
		fmt.Sprintf("%x", sha256.Sum256(value)) != os.Getenv("CN_E2E_SECRET_PROBE_RESULT") {
		t.Fatal("the running workload did not get the reviewed file secret")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		t.Fatal("the runtime secret is not a 0400 file")
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); !ok || owner.Uid != 10000 || owner.Gid != 10000 {
		t.Fatal("the runtime secret does not belong to the workload user")
	}
	if !secretTmpfs() {
		t.Fatal("the runtime secret does not live on tmpfs")
	}
	environ, err := workloadEnvironment()
	if err != nil {
		t.Fatal("could not observe the app process environment")
	}
	defer clear(environ)
	needle := append([]byte(key+"="), value...)
	defer clear(needle)
	hasCompatValue := false
	for _, entry := range bytes.Split(environ, []byte{0}) {
		hasCompatValue = hasCompatValue || bytes.Equal(entry, needle)
	}
	if hasCompatValue != compat {
		t.Fatal("the app process environment did not match the reviewed delivery mode")
	}
}

func workloadEnvironment() ([]byte, error) {
	paths, err := filepath.Glob("/proc/[0-9]*/exe")
	if err != nil {
		return nil, err
	}
	self := fmt.Sprintf("/proc/%d/exe", os.Getpid())
	for _, path := range paths {
		if path == self {
			continue
		}
		if exe, err := os.Readlink(path); err == nil && exe == "/responder" {
			return os.ReadFile(filepath.Join(filepath.Dir(path), "environ"))
		}
	}
	return nil, os.ErrNotExist
}

func secretTmpfs() bool {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, mount := range bytes.Split(mounts, []byte("\n")) {
		before, after, ok := bytes.Cut(mount, []byte(" - "))
		fields := bytes.Fields(before)
		if ok && len(fields) >= 5 && string(fields[4]) == "/run/secrets" && bytes.HasPrefix(after, []byte("tmpfs ")) {
			return true
		}
	}
	return false
}

func TestWorkloadHealth(t *testing.T) {
	if os.Getenv("CN_E2E_DEPLOY_FIXTURE") != "1" {
		t.Skip("Docker health check for the deploy fixture")
	}
	client := http.Client{Timeout: time.Second}
	response, err := client.Get("http://127.0.0.1:8080/ready")
	if err != nil {
		t.Fatal("workload health check could not connect")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatal("workload is not ready")
	}
}
