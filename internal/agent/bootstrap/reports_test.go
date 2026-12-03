package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type reportJournal struct{ ref runtime.ResourceRef }

func (j reportJournal) AppliedResources(context.Context) ([]work.ResourceRef, error) {
	return []work.ResourceRef{j.ref}, nil
}

func (j reportJournal) LastApplied(context.Context, work.ID) (runtime.AppliedResource, error) {
	return runtime.AppliedResource{Generation: j.ref.Generation, OperationID: work.ID{4}, Step: 1, WorkDigest: work.Digest{5}}, nil
}

type fixtureEdgeRenderer struct {
	ref   runtime.ResourceRef
	ready time.Time
}

func (p fixtureEdgeRenderer) Observe(context.Context, runtime.ResourceRef) (runtime.RouteObservation, error) {
	return runtime.RouteObservation{Resource: p.ref, ReadyAt: p.ready, Backends: []runtime.BackendObservation{
		{Ready: true, Endpoint: runtime.ApprovedEndpoint{Host: "10.1.2.3", Port: 33100}},
	}}, nil
}

func (p fixtureEdgeRenderer) ApplySigned(context.Context, runtime.VerifiedEnvelope) (runtime.RouteReceipt, error) {
	return runtime.RouteReceipt{Resource: p.ref, AppliedAt: time.Now(), PublicReadyAt: p.ready}, nil
}

func TestEdgePublicReadinessAndReports(t *testing.T) {
	target := runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}
	ref := runtime.ResourceRef{ID: work.ID{3}, Generation: 2, Fence: 3}
	fixture := fixtureEdgeRenderer{ref: ref}
	edge := edgeRuntime{renderer: fixture, target: target}
	receipt, err := edge.Apply(t.Context(), runtime.VerifiedEnvelope{})
	if err != nil || receipt.Code != "public-readiness-pending" || !receipt.PublicReadyAt.IsZero() {
		t.Fatalf("applied route without public readiness: %+v %v", receipt, err)
	}
	fixture.ready = time.Now().UTC()
	edge.renderer = fixture
	receipt, err = edge.Apply(t.Context(), runtime.VerifiedEnvelope{})
	if err != nil || receipt.Code != "" || !receipt.PublicReadyAt.Equal(fixture.ready) {
		t.Fatalf("publicly ready receipt: %+v %v", receipt, err)
	}
	source := runtimeReportSource{journal: reportJournal{ref}, executor: edge, target: target}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	select {
	case observation := <-source.start(ctx):
		report := observation.GetResources()[0]
		if !report.Ready || report.GetRouteGeneration() != 2 || report.GetAppliedOperationId() != (work.ID{4}).String() ||
			!report.GetPublicReadyAt().AsTime().Equal(fixture.ready) || len(report.ReadyEdgeBackends) != 1 {
			t.Fatalf("missing signed observation data: %+v", report)
		}
		if _, err := workcodec.Canonical(observation); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime observation was not published")
	}
}

// edgeDirectory returns a private route store. TempDir follows the process
// umask, which can leave it group-writable and rejected by the store.
func edgeDirectory(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "edge")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEdgeRejectsNonLoopbackManagementAndProbe(t *testing.T) {
	config := RuntimeConfig{Role: work.RoleEdge, Installation: work.ID{3},
		Target: runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}}
	for _, edge := range []EdgeRuntimeConfig{
		{Listener: "10.2.0.1:8000", TraefikAPI: "127.0.0.1:8080"},
		{Listener: "127.0.0.1:8000", TraefikAPI: "10.2.0.1:8080"},
	} {
		edge.Directory, edge.EntryPoint = edgeDirectory(t), "web"
		config.Edge = &edge
		if _, err := config.openEdge(t.Context()); !errors.Is(err, errcode.RUN002) {
			t.Fatalf("invalid loopback edge was allowed: %+v %v", edge, err)
		}
	}
	config.Edge = &EdgeRuntimeConfig{Directory: edgeDirectory(t), EntryPoint: "web", Listener: "127.0.0.1:8000", TraefikAPI: "127.0.0.1:8080"}
	valid, err := config.openEdge(t.Context())
	if err != nil {
		t.Fatalf("valid local edge fixture: %v", err)
	}
	if err := valid.Close(); err != nil {
		t.Fatal(err)
	}
	config.Edge = &EdgeRuntimeConfig{PeerRanges: []runtime.EdgePeerRange{{Address: netip.MustParseAddr("10.2.0.1"), First: 33000, Last: 34000}}}
	hello := new(workcodec.Hello)
	bind, action := sessionAction(config, hello, nil)
	if bind == nil || action != work.ActionApplyRoute || len(hello.Roles) != 1 || hello.Roles[0] != workcodec.EdgeRole {
		t.Fatalf("peer-range registration did not select edge binder: %+v %v", hello.Roles, action)
	}
}
