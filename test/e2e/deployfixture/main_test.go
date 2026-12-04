//go:build linux && deploy && integration

// deployfixture serves an HTTP workload and checks its own readiness for Docker.
package deployfixture

import (
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestServeWorkload(t *testing.T) {
	if os.Getenv("CN_E2E_DEPLOY_FIXTURE") != "1" {
		t.Skip("HTTP workload for the deploy fixture")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "codename deploy fixture\n")
	})
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	t.Fatal(server.ListenAndServe())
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
