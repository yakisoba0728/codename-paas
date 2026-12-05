package rest

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func requestMetadata(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID, _ := (id.Random{}).New()
		w.Header().Set("X-Request-Id", requestID.String())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		budget := requestTimeout
		if r.Method == http.MethodGet &&
			(strings.HasSuffix(r.URL.Path, "/stream") || strings.HasSuffix(r.URL.Path, "/logs") &&
				preferredStreamType(r.Header.Values("Accept"), true) == observability.NDJSONContentType) {
			budget = observability.MaxDuration + requestTimeout
		}
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		ctx = ports.WithRequestID(ctx, ports.RequestID(requestID))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func badRequest(w http.ResponseWriter, r *http.Request, _ error) {
	writeProblem(w, r, errcode.REQ001)
}

func writeProblem(w http.ResponseWriter, r *http.Request, err error) {
	requestID := work.ID(ports.RequestIDFromContext(r.Context()))
	if errors.Is(r.Context().Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		err = errcode.New(errcode.PLATFORM002, err)
	}
	problem, _ := errcode.ToProblem(err, requestID.String())
	if writer, ok := w.(*auditResponseWriter); ok {
		writer.audit.entry.Code = string(problem.Code)
		if auditErr := writer.record(r.Context(), problem.Status); auditErr != nil && problem.Status == http.StatusUnauthorized {
			err = errcode.New(errcode.PLATFORM002, auditErr)
			problem, _ = errcode.ToProblem(err, requestID.String())
		}
	}
	if problem.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if problem.Status == http.StatusTooManyRequests || problem.Status == http.StatusServiceUnavailable {
		var hint interface{ RetryAfter() time.Duration }
		seconds := int64(1)
		if errors.As(err, &hint) {
			delay := hint.RetryAfter()
			if delay > 0 {
				seconds = 1 + int64((delay-1)/time.Second)
			}
		}
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(problem.Status)
	var expired *observability.ExpiredCursor
	if errors.As(err, &expired) && problem.Status == http.StatusGone {
		problem.FirstAvailableCursor = expired.FirstAvailable
	}
	if blocker := errcode.BlockingOperation(err); blocker != (work.ID{}) && problem.Code == errcode.RES002 {
		uid := server.UID(blocker)
		_ = json.NewEncoder(w).Encode(struct {
			errcode.Problem
			OperationRef server.UID      `json:"operationRef"`
			Remedies     []server.Remedy `json:"remedies"`
		}{problem, uid, []server.Remedy{{Action: "getOperation", ResourceRef: &uid}}})
		return
	}
	if writeRouteDependency(w, problem, err) {
		return
	}
	_ = json.NewEncoder(w).Encode(problem)
}

// writeRouteDependency writes R-KR9's removal conflict. No operation blocks
// the removal, so operationRef stays empty and each remedy is the
// planRouteDelete of a route that still points to it.
func writeRouteDependency(w http.ResponseWriter, problem errcode.Problem, err error) bool {
	scope, routes := errcode.DependentRoutes(err)
	if len(routes) == 0 || problem.Code != errcode.RES002 {
		return false
	}
	remedies := make([]server.Remedy, 0, len(routes))
	for _, route := range routes {
		uid := server.UID(route)
		url := "/api/v1/organizations/" + scope.Organization.String() + "/projects/" + scope.Project.String() +
			"/environments/" + scope.Environment.String() + "/routes/" + route.String() + "/delete/plan"
		remedies = append(remedies, server.Remedy{Action: server.RemedyActionReplan, ResourceRef: &uid, Url: &url})
	}
	_ = json.NewEncoder(w).Encode(struct {
		errcode.Problem
		Remedies []server.Remedy `json:"remedies"`
	}{problem, remedies})
	return true
}
