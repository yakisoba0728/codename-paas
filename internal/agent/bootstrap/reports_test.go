package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/executor"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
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

func TestEdgeTunnelManagementEndpoint(t *testing.T) {
	config := RuntimeConfig{
		Installation: work.ID{3},
		Target:       runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}},
		Edge: &EdgeRuntimeConfig{
			Directory: edgeDirectory(t), Listener: "127.0.0.1:8000",
			Tunnel: &TunnelEdgeConfig{Directory: edgeDirectory(t), Listener: "127.0.0.1:8001", EntryPoint: "tunnel"},
		},
	}
	for _, tt := range []struct{ name, address string }{
		{"missing", ""},
		{"non-loopback", "10.2.0.1:9000"},
		{"zero port", "127.0.0.1:0"},
		{"shared with default edge", "127.0.0.1:8080"},
		{"mapped alias of default edge", "[::ffff:127.0.0.1]:8080"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config.Edge.Tunnel.TraefikAPI = tt.address
			if _, err := config.openTunnelRenderer(t.Context(), nil, time.Second); !errors.Is(err, errcode.RUN002) {
				t.Fatalf("tunnel management endpoint %q: got %v, want RUN002", tt.address, err)
			}
		})
	}
	config.Edge.TraefikAPI = "127.0.0.1:9000"
	config.Edge.Tunnel.TraefikAPI = "127.0.0.1:9000"
	if _, err := config.openTunnelRenderer(t.Context(), nil, time.Second); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("shared with configured edge: got %v, want RUN002", err)
	}
	config.Edge.Tunnel.TraefikAPI = "127.0.0.1:9001"
	renderer, err := config.openTunnelRenderer(t.Context(), nil, time.Second)
	if err != nil {
		t.Fatalf("separate management endpoint was refused: %v", err)
	}
	if err := renderer.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEdgeWithoutACMEOffersOnlyTunnel(t *testing.T) {
	config := RuntimeConfig{
		Role: work.RoleEdge, Installation: work.ID{3},
		Target:      runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}},
		JournalPath: filepath.Join(edgeDirectory(t), "journal.db"),
		Edge: &EdgeRuntimeConfig{
			Directory: edgeDirectory(t), EntryPoint: "web", Listener: "127.0.0.1:8000",
			Tunnel: &TunnelEdgeConfig{Directory: edgeDirectory(t), Listener: "127.0.0.1:8001", EntryPoint: "tunnel", TraefikAPI: "127.0.0.1:9001"},
		},
	}
	components, err := config.openEdge(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := components.Close(); err != nil {
			t.Error(err)
		}
	}()
	routes, ok := components.Executor.(executor.EdgeRoutes)
	if !ok || routes.Tunnel == nil || routes.Renderer != nil {
		t.Fatal("a tunnel-only edge needs its HTTPS tunnel renderer and must refuse the ACME profile")
	}
	if _, err := routes.Capabilities(t.Context(), config.Target); err != nil {
		t.Fatalf("the tunnel renderer could not serve signed routes: %v", err)
	}
}

func TestEdgeRouteProbeReadsSelectedTraefik(t *testing.T) {
	const host = "app.example.test"
	listener := netip.MustParseAddrPort("127.0.0.1:8000")
	served := &probe.ServedCertificate{LeafSHA256: [32]byte{1}, NotAfter: time.Unix(2000, 0).UTC(), ServerName: host}
	request := func(_ context.Context, addr netip.AddrPort, gotHost, header string) (int, string, *probe.ServedCertificate, error) {
		if addr != listener || gotHost != host || header != "" {
			t.Fatalf("unexpected probe target: %s %q %q", addr, gotHost, header)
		}
		return http.StatusOK, "", served, nil
	}
	for _, revision := range []string{strings.Repeat("a", 64), strings.Repeat("b", 64)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/http/routers" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, "[{\"name\":\"route-test@file\",\"rule\":\"Host(`%s`)\",\"service\":\"route-test-%s@file\",\"status\":\"enabled\"}]", host, revision)
		}))
		t.Cleanup(server.Close)
		management := netip.MustParseAddrPort(server.Listener.Addr().String())
		got, err := routeProbe(management, listener, request)(t.Context(), host)
		if err != nil || got.StatusCode != http.StatusOK || got.Revision != revision {
			t.Fatalf("management endpoint %s: got %+v, %v; want revision %s", management, got, err, revision)
		}
		// The verified leaf of the route probe becomes the route's serving certificate.
		if got.Certificate == nil || got.Certificate.LeafSHA256 != served.LeafSHA256 || !got.Certificate.NotAfter.Equal(served.NotAfter) ||
			got.Certificate.ServerName != host {
			t.Fatalf("route probe certificate = %+v", got.Certificate)
		}
	}
}

type candidateJournal struct {
	reportJournal
}

func (j candidateJournal) CandidateWork(context.Context) ([]runtime.CandidateWork, error) {
	return []runtime.CandidateWork{{Resource: j.ref, Applied: runtime.AppliedResource{Generation: j.ref.Generation,
		OperationID: work.ID{4}, WorkDigest: work.Digest{5}}}}, nil
}

type candidateReporter struct {
	runtime.RuntimeExecutor
	seen runtime.CandidateObservation
}

func (e *candidateReporter) ObserveCandidate(context.Context, runtime.ResourceRef) (runtime.CandidateObservation, error) {
	return e.seen, nil
}

func TestReadinessTransitionBetweenConnectorPollsResetsTheInterval(t *testing.T) {
	ref := runtime.ResourceRef{ID: work.ID{3}, Generation: 2, Fence: 3}
	executor := &candidateReporter{seen: runtime.CandidateObservation{Revision: work.ID{6}, Image: work.Digest{7},
		Instance: work.Digest{8}, Ready: true, ObservedAt: time.Now()}}
	source := runtimeReportSource{journal: candidateJournal{reportJournal{ref}}, executor: executor,
		target: runtime.TargetRef{Kind: work.RuntimeKubernetes}}
	reports := make(chan *workcodec.Observation, 3)
	previous := source.collectCandidates(t.Context(), reports, nil)
	executor.seen.Instance = work.Digest{9}
	previous = source.collectCandidates(t.Context(), reports, previous)
	source.collectCandidates(t.Context(), reports, previous)
	if len(reports) != 3 {
		t.Fatalf("reported %d of 3 observations", len(reports))
	}
	for i, want := range []bool{true, false, true} {
		if got := (<-reports).Resources[0].GetReady(); got != want {
			t.Fatalf("poll %d ready=%t, want %t", i, got, want)
		}
	}
}

type sweepJournal struct {
	candidateJournal
	refs []work.ResourceRef
}

func (j sweepJournal) AppliedResources(context.Context) ([]work.ResourceRef, error) {
	return j.refs, nil
}

func (j sweepJournal) LastApplied(_ context.Context, id work.ID) (runtime.AppliedResource, error) {
	for _, ref := range j.refs {
		if ref.ID == id {
			return runtime.AppliedResource{Generation: ref.Generation, OperationID: work.ID{4}, Step: 1, WorkDigest: work.Digest{5}}, nil
		}
	}
	return runtime.AppliedResource{}, errors.New("not applied")
}

// slowSweep observes every applied resource until the probe deadline, as a
// connector that holds route resources may.
type slowSweep struct{ *candidateReporter }

func (slowSweep) Observe(ctx context.Context, _ runtime.TargetRef, _ runtime.ResourceRef) (runtime.Observation, error) {
	<-ctx.Done()
	return runtime.Observation{}, ctx.Err()
}

// A slow resource sweep does not stretch the candidate readiness interval.
func TestCandidateReadinessKeepsCadenceDuringSlowSweep(t *testing.T) {
	ref := runtime.ResourceRef{ID: work.ID{3}, Generation: 2, Fence: 3}
	refs := []work.ResourceRef{ref, {ID: work.ID{0x52}, Generation: 3}, {ID: work.ID{0x53}, Generation: 3}, {ID: work.ID{0x54}, Generation: 3}}
	executor := slowSweep{&candidateReporter{seen: runtime.CandidateObservation{Revision: work.ID{6}, Image: work.Digest{7},
		Instance: work.Digest{8}, Ready: true, ObservedAt: time.Now()}}}
	source := runtimeReportSource{journal: sweepJournal{candidateJournal{reportJournal{ref}}, refs}, executor: executor,
		target: runtime.TargetRef{Kind: work.RuntimeKubernetes}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reports := source.start(ctx)
	// The sweep takes four probe deadlines, 12 seconds; two candidate polls fit
	// in one report interval and a little more.
	deadline := time.After(reportInterval + 2*time.Second)
	var candidates []time.Time
	for len(candidates) < 2 {
		select {
		case report := <-reports:
			if report.GetResources()[0].GetRevisionId() != "" {
				candidates = append(candidates, time.Now())
			}
		case <-deadline:
			t.Fatalf("the slow sweep delayed candidate readiness: %d polls", len(candidates))
		}
	}
	cancel()
	for range reports {
	}
}
