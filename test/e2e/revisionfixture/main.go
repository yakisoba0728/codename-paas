// revisionfixture exposes the identity injected at deployment time.
package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"time"
)

func main() {
	const buildID = "codename-revision-fixture-v1"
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
	log.Fatal(server.ListenAndServe())
}
