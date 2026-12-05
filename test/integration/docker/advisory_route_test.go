//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
)

func edgeAdvisoryLabels(name string) map[string]string {
	labels := map[string]string{"codename.example/test-run": name}
	if gate := os.Getenv("CODENAME_IR0_GATE_ID"); gate != "" {
		labels["codename.example/ir0-gate"] = gate
	}
	return labels
}

// routeEdgeLab is a served Traefik route on DinD that the D halves of the route advisories attack. Every attack must
// leave the watched dynamic files, the renderer's last-known route and what Traefik serves as they were.
type routeEdgeLab struct {
	ctx         context.Context
	nodes       [3]node
	digest      work.Digest
	renderer    *traefik.Renderer
	edge        fixtureEdge
	target      runtime.TargetRef
	control     runtime.RouteIntent
	path, stage string
	active      []byte
	routes      int
	staged      int
	last        runtime.LastKnownRoute
	served      traefik.ProbeResponse
}

func openRouteEdgeLab(t *testing.T, purpose string) *routeEdgeLab {
	t.Helper()
	t.Setenv("CN_TEST_UPLINK_AGENT", filepath.Join(buildR2Binaries(t, "../../../cmd/codename-agent"), "codename-agent"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, purpose), UnixSocket: true})
	l := &routeEdgeLab{ctx: ctx}
	for i, lab := range labs {
		l.nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	l.digest = loadFixture(t, ctx, l.nodes, labs[0].ImageID)
	l.edge = openFixtureEdge(t, &l.nodes, labs, l.digest)
	l.target = l.nodes[0].target
	l.renderer = must(traefik.New(ctx, l.edge.root, l.edge.request, traefik.Options{
		EntryPoint: "web", Target: l.target, Installation: installationID,
		ReservedHosts: []runtime.ApprovedHostname{"management.edge.test"},
	}))
	t.Cleanup(func() { check(t, l.renderer.Close()) })
	l.control = runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{0x40}, Generation: 1, Fence: 1},
		Hostname: "e2e-docker.edge.test", Backends: l.edge.backends,
	}
	must(l.renderer.ApplySigned(ctx, signedEdgeRoute(t, ctx, l.target, l.control, l.edge.allowed)))
	l.path = filepath.Join(l.edge.root, "dynamic", "route-"+l.control.Resource.ID.String()+".yml")
	l.active = must(os.ReadFile(l.path))
	l.routes = len(must(os.ReadDir(filepath.Dir(l.path))))
	l.stage = filepath.Join(l.edge.root, "stage")
	l.staged = len(must(os.ReadDir(l.stage)))
	l.last = must(l.renderer.LastKnownRoute(ctx, l.control.Resource.ID))
	l.served = must(l.edge.request(ctx, l.control.Hostname))
	if l.served.StatusCode != http.StatusOK || l.served.Revision == "" {
		t.Fatalf("approved route is not served: %+v", l.served)
	}
	return l
}

// next is a valid next generation of the served route.
func (l *routeEdgeLab) next() runtime.RouteIntent {
	next := l.control
	next.Backends = slices.Clone(l.control.Backends)
	next.Resource.Generation++
	next.Resource.Fence++
	return next
}

// unchanged requires the served route, its files and its last-known revision as they were, then records the D effect.
func (l *routeEdgeLab) unchanged(t *testing.T) {
	t.Helper()
	staged := len(must(os.ReadDir(l.stage)))
	if staged != l.staged {
		t.Fatal("rejected route changed the staged files")
	}
	routes, active := len(must(os.ReadDir(filepath.Dir(l.path)))), must(os.ReadFile(l.path))
	last := must(l.renderer.LastKnownRoute(l.ctx, l.control.Resource.ID))
	if routes != l.routes || !bytes.Equal(l.active, active) || last != l.last {
		t.Fatal("rejected route changed the active files or last-known revision")
	}
	observed := must(l.edge.request(l.ctx, l.control.Hostname))
	if observed != l.served {
		t.Fatalf("rejected route changed serving state: %+v", observed)
	}
	t.Log(effectLine([]any{l.staged, l.routes, l.active, l.last, l.served}, []any{staged, routes, active, last, observed},
		"정상 Traefik 라우트 유지, 거부 뒤 활성 파일·서빙 리비전 변화 0"))
}

// refusePrepare requires the renderer to refuse to stage the changed next route.
func (l *routeEdgeLab) refusePrepare(t *testing.T, last runtime.LastKnownRoute, change func(*runtime.RouteIntent)) {
	t.Helper()
	next := l.next()
	change(&next)
	if _, err := l.renderer.Prepare(l.ctx, last, next); !errors.Is(err, traefik.ErrRoute) {
		t.Fatalf("route %q was not rejected: %v", next.Hostname, err)
	}
	l.unchanged(t)
}

// refuseApply stages the valid next route, lets attack change the staged candidate or the work that reaches Apply, and
// requires Apply to refuse before anything is published.
func (l *routeEdgeLab) refuseApply(t *testing.T, attack func(t *testing.T, candidate string, next runtime.RouteIntent) *runtime.VerifiedEnvelope) {
	t.Helper()
	next := l.next()
	envelope := signedEdgeRoute(t, l.ctx, l.target, next, l.edge.allowed)
	intent := envelope.Action().(interface{ RouteIntent() runtime.RouteIntent }).RouteIntent()
	prepared := must(l.renderer.Prepare(l.ctx, l.last, intent))
	candidate := filepath.Join(l.stage, filepath.Base(l.path))
	discard := func() {
		if err := os.Remove(candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
			check(t, err)
		}
	}
	t.Cleanup(discard)
	if replaced := attack(t, candidate, intent); replaced != nil {
		envelope = *replaced
	}
	receipt, err := l.renderer.Apply(l.ctx, envelope, prepared)
	if !errors.Is(err, traefik.ErrRoute) || !receipt.AppliedAt.IsZero() {
		t.Fatalf("route receipt=%+v, want rejection before publication: %v", receipt, err)
	}
	// The candidate this test staged is not published; what Traefik watches and serves must be as it was.
	discard()
	l.unchanged(t)
}

// routeAction is work that names a route intent under an action kind of the test's choosing.
type routeAction struct {
	kind   work.ActionKind
	intent runtime.RouteIntent
}

func (a routeAction) Kind() work.ActionKind            { return a.kind }
func (a routeAction) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (a routeAction) RouteIntent() runtime.RouteIntent { return a.intent }

// boundRoute binds intent to the edge's work key under kind, as a verified envelope that skipped the signed binder.
func (l *routeEdgeLab) boundRoute(t *testing.T, intent runtime.RouteIntent, kind work.ActionKind) runtime.VerifiedEnvelope {
	t.Helper()
	key := runtime.WorkKey{InstallationID: installationID, OrganizationID: work.ID{5}, OperationID: work.ID{6}, TargetID: l.target.TargetID}
	return must(runtime.BindVerifiedEnvelope(key, l.target, routeAction{kind, intent}, work.Digest{1}))
}

func hostnameAttack(host runtime.ApprovedHostname) func(*runtime.RouteIntent) {
	return func(intent *runtime.RouteIntent) { intent.Hostname = host }
}

// TestDockerRouteAdvisories binds the Docker-only route cells. The cells that the K Gateway also enforces run in
// TestGatewayRuntimeAdvisories against the same kind of lab.
func TestDockerRouteAdvisories(t *testing.T) {
	l := openRouteEdgeLab(t, "route-advisory")
	for _, tc := range []struct {
		suite, id string
		host      runtime.ApprovedHostname
	}{
		{"CT-VOL-01", "GHSA-ggqh-98fj-8mg9", "dynamic/route.yml"},
		{"CT-VOL-01", "GHSA-j6qq-xg73-ghqg", "certs/edge.test"},
		{"CT-VOL-01", "GHSA-q7rg-2j7p-83gp", "edge.test%2froute"},
		{"CT-VOL-01", "GHSA-q9qw-ch66-5hw3", "/fixture/edge.test"},
	} {
		t.Run(tc.suite+"/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			l.refusePrepare(t, l.last, hostnameAttack(tc.host))
		})
	}
	for _, tc := range []struct {
		suite, id string
		replace   func(*testing.T, string)
	}{
		{"CT-EDGE-01", "GHSA-ggqh-98fj-8mg9", func(t *testing.T, candidate string) {
			check(t, os.WriteFile(candidate, []byte("{}"), 0o644))
		}},
		{"CT-VOL-01", "GHSA-h8q2-p3w4-m3mr", func(t *testing.T, candidate string) {
			copy := filepath.Join(t.TempDir(), "candidate.yml")
			check(t, os.WriteFile(copy, must(os.ReadFile(candidate)), 0o600))
			check(t, os.Remove(candidate))
			check(t, os.Symlink(copy, candidate))
		}},
	} {
		t.Run(tc.suite+"/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			l.refuseApply(t, func(t *testing.T, candidate string, _ runtime.RouteIntent) *runtime.VerifiedEnvelope {
				tc.replace(t, candidate)
				return nil
			})
		})
	}
}

// effectLine records the node state the test measured before and after a refusal as two digests of its printed form;
// the RC ledger counts a D effect only with equal digests.
func effectLine(before, after any, note string) string {
	return fmt.Sprintf("runtime effect D: state=%x=%x %s", sha256.Sum256(fmt.Appendf(nil, "%v", before)),
		sha256.Sum256(fmt.Appendf(nil, "%v", after)), note)
}
