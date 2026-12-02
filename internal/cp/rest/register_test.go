package rest

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
)

func TestCTGEN01ExposureMatchesSourceAndRegisteredRoutes(t *testing.T) {
	source, err := openapi3.NewLoader().LoadFromFile("../../../api/openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := server.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := catalog(doc)
	if err != nil {
		t.Fatal(err)
	}
	for key, op := range operations {
		original := source.Paths.Find(key.path).GetOperation(key.method)
		if original.OperationID != op.id || original.Extensions["x-stability"] != "alpha" ||
			original.Extensions["x-codename-policy"] != op.policy {
			t.Errorf("exposure differs from source for %s %s", key.method, key.path)
		}
	}
	for _, listener := range []surface{management, unix, webhook} {
		service := &strictServer{}
		router, err := register(service, service.authorize(listener), listener, middleware.UnixOrigin(), operations)
		if err != nil {
			t.Fatal(err)
		}
		assertRoutes(t, router.(chi.Routes), operations, listener)
	}
}

func assertRoutes(t *testing.T, router chi.Routes, operations map[routeKey]operation, listener surface) {
	t.Helper()
	seen := make(map[routeKey]bool)
	err := chi.Walk(router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		key := routeKey{method, path}
		if op, exists := operations[key]; !exists || op.surface != listener {
			t.Errorf("unlisted route %s %s on listener %d", method, path, listener)
		}
		seen[key] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, op := range operations {
		if op.surface == listener && !seen[key] {
			t.Errorf("missing route %s %s on listener %d", key.method, key.path, listener)
		}
	}
}

func TestIR1C01WebhookDoesNotServeBootstrap(t *testing.T) {
	service := &strictServer{}
	router, err := register(service, service.authorize(webhook), webhook, middleware.Origin{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/bootstrap/status"},
		{http.MethodPost, "/api/v1/bootstrap/begin"},
		{http.MethodPost, "/api/v1/bootstrap/complete"},
		{http.MethodPost, "/api/v1/hooks/github/preview"},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), tt.method, tt.path, nil))
		if w.Code != http.StatusNotFound || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: %d %s", tt.method, tt.path, w.Code, w.Body)
		}
	}
}
