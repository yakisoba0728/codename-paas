// revisionfixture exposes the identity injected at deployment time.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
)

func main() {
	const buildID = "codename-revision-fixture-v2"
	marker := os.Getenv("FIXTURE_MARKER")
	instance, err := os.Hostname()
	if err != nil || instance == "" || !regexp.MustCompile(`^[a-zA-Z0-9-]{1,64}$`).MatchString(marker) {
		log.Fatal("invalid fixture identity")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Codename-Fixture-Build", buildID)
		w.Header().Set("X-Codename-Fixture-Marker", marker)
		w.Header().Set("X-Codename-Fixture-Instance", instance)
		if _, err := os.Stat("/fault/unhealthy"); !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "unhealthy", http.StatusInternalServerError)
			return
		}
		switch r.URL.Path {
		case "/", "/ready":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})
	server := &http.Server{
		Addr: ":8080", Handler: handler, ReadHeaderTimeout: time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 5 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	exited := make(chan error, 1)
	go func() { exited <- server.ListenAndServe() }()
	select {
	case err := <-exited:
		log.Fatal(err)
	case <-ctx.Done():
		timeout, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(timeout); err != nil {
			log.Fatal(err)
		}
	}
}
