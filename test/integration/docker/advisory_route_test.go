//go:build integration

package docker_test

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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

func TestDockerRouteAdvisories(t *testing.T) {
	t.Setenv("CN_TEST_UPLINK_AGENT", filepath.Join(buildR2Binaries(t, "../../../cmd/codename-agent"), "codename-agent"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: testkit.DinDRunPrefix(t, "route-advisory"), UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	edge := openFixtureEdge(t, &nodes, labs, digest)
	target := nodes[0].target
	renderer := must(traefik.New(ctx, edge.root, edge.request, traefik.Options{
		EntryPoint: "web", Target: target, Installation: installationID,
		ReservedHosts: []runtime.ApprovedHostname{"management.edge.test"},
	}))
	t.Cleanup(func() { check(t, renderer.Close()) })
	control := runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{0x40}, Generation: 1, Fence: 1},
		Hostname: "e2e-docker.edge.test", Backends: edge.backends,
	}
	must(renderer.ApplySigned(ctx, signedEdgeRoute(t, ctx, target, control, edge.allowed)))
	path := filepath.Join(edge.root, "dynamic", "route-"+control.Resource.ID.String()+".yml")
	active := must(os.ReadFile(path))
	routes := must(os.ReadDir(filepath.Dir(path)))
	stage := filepath.Join(edge.root, "stage")
	staged := must(os.ReadDir(stage))
	served := must(edge.request(ctx, control.Hostname))
	if served.StatusCode != http.StatusOK || served.Revision == "" {
		t.Fatalf("approved route is not served: %+v", served)
	}

	for _, tc := range []struct {
		suite, id string
		host      runtime.ApprovedHostname
	}{
		{"CT-EDGE-01", "GHSA-5qmc-4xhw-j6vp", "management.edge.test"},
		{"CT-EDGE-01", "GHSA-q9qw-ch66-5hw3", "*.edge.test"},
		{"CT-POL-01", "GHSA-478p-cx3j-hghc", "invalid hostname"},
		{"CT-POL-01", "GHSA-ggqh-98fj-8mg9", "invalid hostname"},
		{"CT-POL-01", "GHSA-q9qw-ch66-5hw3", "edge.test/invalid"},
		{"CT-VOL-01", "GHSA-ggqh-98fj-8mg9", "dynamic/route.yml"},
		{"CT-VOL-01", "GHSA-j6qq-xg73-ghqg", "certs/edge.test"},
		{"CT-VOL-01", "GHSA-q7rg-2j7p-83gp", "edge.test%2froute"},
		{"CT-VOL-01", "GHSA-q9qw-ch66-5hw3", "/fixture/edge.test"},
	} {
		t.Run(tc.suite+"/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			current := must(renderer.LastKnownRoute(ctx, control.Resource.ID))
			next := control
			next.Hostname = tc.host
			next.Resource.Generation++
			next.Resource.Fence++
			_, err := renderer.Prepare(ctx, current, next)
			if !errors.Is(err, traefik.ErrRoute) {
				t.Fatalf("route with unapproved hostname was not rejected: %v", err)
			}
			after := must(os.ReadDir(filepath.Dir(path)))
			if len(after) != len(routes) || !bytes.Equal(active, must(os.ReadFile(path))) ||
				len(must(os.ReadDir(stage))) != len(staged) || must(renderer.LastKnownRoute(ctx, control.Resource.ID)) != current {
				t.Fatal("rejected route changed the watched files")
			}
			if observed := must(edge.request(ctx, control.Hostname)); observed != served {
				t.Fatalf("rejected route changed serving state: %+v", observed)
			}
			t.Log("runtime effect D: 정상 Traefik 라우트 유지, 거부 뒤 활성 파일·서빙 리비전 변화 0")
		})
	}
}
