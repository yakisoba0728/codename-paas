package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestRequestDeadline(t *testing.T) {
	handler := requestMetadata(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadline, ok := r.Context().Deadline()
		if remaining := time.Until(deadline); !ok || remaining > 15*time.Second || remaining < 14*time.Second {
			t.Fatalf("unexpected request deadline: %s", remaining)
		}
		writeProblem(w, r, context.DeadlineExceeded)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	var problem errcode.Problem
	if err := json.NewDecoder(response.Body).Decode(&problem); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusServiceUnavailable || problem.Code != errcode.PLATFORM002 ||
		!problem.Retryable || response.Header().Get("Retry-After") == "" ||
		problem.RequestID != response.Header().Get("X-Request-Id") {
		t.Fatalf("unexpected deadline response: %d %v", response.Code, problem)
	}
}
