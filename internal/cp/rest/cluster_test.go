package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type clusterVerifierFunc func(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error)

func (verify clusterVerifierFunc) VerifyCluster(ctx context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	return verify(ctx, target)
}

func TestVerifyClusterHTTPContract(t *testing.T) {
	org, cluster := work.ID{1}, work.ID{2}
	subject, err := model.NewSubject(model.SubjectID(work.ID{3}), model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := server.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := catalog(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []clusterCase{
		{name: "verified", status: 200},
		{name: "verification unconfigured", status: 503, unconfigured: true},
		{name: "verification failed", status: 422, verifyErr: errcode.RUN002},
		{name: "unverified capabilities", status: 422, diagnostic: true},
		{name: "incorrect resolution", status: 404, wrongTarget: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkClusterContract(t, operations, subject, org, cluster, tc)
		})
	}
}

type clusterCase struct {
	name                                  string
	status                                int
	verifyErr                             error
	diagnostic, wrongTarget, unconfigured bool
}

func checkClusterContract(t *testing.T, operations map[routeKey]operation, subject ports.Principal, org, cluster work.ID, tc clusterCase) {
	target := runtime.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{5}, AgentID: work.ID{4}}
	boundCluster := cluster
	if tc.wrongTarget {
		boundCluster = work.ID{9}
	}
	calls := 0
	service := &strictServer{deps: Dependencies{
		Authorize: func(_ context.Context, auth Authorization) (ports.Principal, error) {
			if auth.Operation != "verifyCluster" || auth.Policy != "inventory:read" || auth.OrganizationID != org.String() {
				t.Fatalf("request authorization: %+v", auth.Operation)
			}
			return subject, nil
		},
		ResolveCluster: func(_ context.Context, principal ports.Principal, gotOrg, gotCluster work.ID) (ClusterBinding, error) {
			if !principal.Valid() || gotOrg != org || gotCluster != cluster {
				t.Fatal("resolver invoked without the authorized tenant and cluster")
			}
			return ClusterBinding{
				OrganizationID: org, ClusterID: boundCluster, Target: target,
				Verifier: clusterVerifierFunc(func(_ context.Context, got runtime.TargetRef) (runtime.CapabilitySet, error) {
					calls++
					if got != target {
						t.Fatalf("verifier target = %+v", got)
					}
					var caps runtime.CapabilitySet
					if tc.diagnostic {
						caps.Diagnostics = runtime.Diagnostics{{Code: "unverified", Field: "admission"}}
					}
					return caps, tc.verifyErr
				}),
			}, nil
		},
	}}
	verifyRoute := routeKey{http.MethodPost, "/api/v1/organizations/{orgId}/clusters/{clusterId}/verify"}
	if !service.deps.exposes(operations[verifyRoute]) {
		t.Fatal("the cluster resolver must expose verification without fleet inventory")
	}
	if tc.unconfigured {
		service.deps.ResolveCluster = nil
	}
	router, err := register(service, management, middleware.UnixOrigin(), operations)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/v1/organizations/"+org.String()+"/clusters/"+cluster.String()+"/verify", strings.NewReader("{}"))
	request.Host = "unix.invalid"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer fixture-session")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	code := map[int]string{422: "E-RUN-002", 503: "E-PLATFORM-002"}[tc.status]
	if response.Code != tc.status || !strings.Contains(response.Body.String(), code) {
		t.Fatalf("got %d %s, want HTTP %d %s", response.Code, response.Body, tc.status, code)
	}
	if (calls == 0) != (tc.wrongTarget || tc.unconfigured) {
		t.Fatalf("VerifyCluster calls = %d", calls)
	}
}

func TestClusterPlanRequiresGatewaySectionName(t *testing.T) {
	spec, err := server.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	plan := spec.Components.Schemas["ClusterPlan"].Value
	listener := plan.Properties["gatewayListener"]
	if !slices.Contains(plan.Required, "gatewayListener") || listener == nil {
		t.Fatal("ClusterPlan must require gatewayListener")
	}
	for _, name := range []string{"https", "https.public"} {
		if err := listener.Value.VisitJSON(name); err != nil {
			t.Fatalf("valid Gateway SectionName %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "HTTPS", "https/internal"} {
		if err := listener.Value.VisitJSON(name); err == nil {
			t.Fatalf("invalid Gateway SectionName %q accepted", name)
		}
	}
}
