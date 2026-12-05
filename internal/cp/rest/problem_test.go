package rest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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

// TestRouteDependencyProblem is R-KR9: removing a placement that routes still
// point to is 409 E-RES-002 with no operationRef, and each remedy is the
// planRouteDelete of one of those routes within the response contract.
func TestRouteDependencyProblem(t *testing.T) {
	scope := errcode.RouteScope{Organization: work.ID{1}, Project: work.ID{2}, Environment: work.ID{3}}
	routes := []work.ID{{4}, {5}}
	response := httptest.NewRecorder()
	writeProblem(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil),
		errcode.RouteDependency(scope, routes))
	decoder := json.NewDecoder(response.Body)
	decoder.DisallowUnknownFields()
	var problem server.Problem
	if err := decoder.Decode(&problem); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusConflict || problem.Code != string(errcode.RES002) || problem.OperationRef != nil ||
		problem.Remedies == nil || len(*problem.Remedies) != len(routes) {
		t.Fatalf("route dependency problem: %d %+v", response.Code, problem)
	}
	for i, remedy := range *problem.Remedies {
		want := "/api/v1/organizations/" + scope.Organization.String() + "/projects/" + scope.Project.String() +
			"/environments/" + scope.Environment.String() + "/routes/" + routes[i].String() + "/delete/plan"
		if !remedy.Action.Valid() || remedy.Action != server.RemedyActionReplan || remedy.ResourceRef == nil ||
			work.ID(*remedy.ResourceRef) != routes[i] || remedy.Url == nil || *remedy.Url != want {
			t.Fatalf("remedy %d does not name planRouteDelete of route %s: %+v", i, routes[i], remedy)
		}
	}
	many := make([]work.ID, 12)
	for i := range many {
		many[i] = work.ID{byte(i + 1)}
	}
	if _, kept := errcode.DependentRoutes(errcode.RouteDependency(scope, many)); len(kept) != 8 {
		t.Fatalf("a route dependency keeps %d remedies past the contract limit", len(kept))
	}
	if _, kept := errcode.DependentRoutes(errcode.RES002); kept != nil {
		t.Fatal("a plain conflict names dependent routes")
	}
}
