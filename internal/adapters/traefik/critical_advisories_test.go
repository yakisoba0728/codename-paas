package traefik

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// routeAttack receives the confirmed route and a valid next generation of it.
type routeAttack func(*testing.T, *fixture, runtime.LastKnownRoute, runtime.RouteIntent) error

func prepareWith(change func(*runtime.RouteIntent)) routeAttack {
	return func(t *testing.T, f *fixture, last runtime.LastKnownRoute, next runtime.RouteIntent) error {
		change(&next)
		_, err := f.renderer.Prepare(t.Context(), last, next)
		return err
	}
}

func hostname(host runtime.ApprovedHostname) routeAttack {
	return prepareWith(func(intent *runtime.RouteIntent) { intent.Hostname = host })
}

func backend(host string) routeAttack {
	return prepareWith(func(intent *runtime.RouteIntent) { intent.Backends[0].Host = host })
}

// applyWith stages the valid next route and changes what reaches Apply.
func applyWith(change func(*testing.T, *fixture, runtime.RouteIntent) runtime.VerifiedEnvelope) routeAttack {
	return func(t *testing.T, f *fixture, last runtime.LastKnownRoute, next runtime.RouteIntent) error {
		prepared := f.prepare(t, last, next)
		_, err := f.renderer.Apply(t.Context(), change(t, f, next), prepared)
		return err
	}
}

// watched returns the active route document and the file names Traefik watches.
func (f *fixture) watched(t *testing.T, ref runtime.ResourceRef) ([]byte, []string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.directory, watchDir))
	if err != nil {
		t.Fatal(err)
	}
	active, err := f.renderer.readRegular(activePath(ref))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return active, names
}

var advisoryRoutes = []struct {
	suite, id string
	attack    routeAttack
}{
	{"CT-EDGE-01", "GHSA-478p-cx3j-hghc", applyWith(func(t *testing.T, _ *fixture, next runtime.RouteIntent) runtime.VerifiedEnvelope {
		next.Backends = []runtime.ApprovedEndpoint{{Host: "10.2.0.9", Port: 8080}}
		return verified(t, next, work.ActionApplyRoute)
	})},
	{"CT-EDGE-01", "GHSA-5qmc-4xhw-j6vp", hostname("admin.example.test")},
	{"CT-EDGE-01", "GHSA-ggqh-98fj-8mg9", applyWith(func(t *testing.T, f *fixture, next runtime.RouteIntent) runtime.VerifiedEnvelope {
		if err := f.renderer.root.WriteFile(stagedPath(next.Resource), []byte(`{"http":{}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		return verified(t, next, work.ActionApplyRoute)
	})},
	{"CT-EDGE-01", "GHSA-h8q2-p3w4-m3mr", func(t *testing.T, f *fixture, _ runtime.LastKnownRoute, next runtime.RouteIntent) error {
		next.Resource = runtime.ResourceRef{ID: work.ID{2}, Generation: 1, Fence: 1}
		_, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, next)
		return err
	}},
	{"CT-EDGE-01", "GHSA-j6qq-xg73-ghqg", applyWith(func(t *testing.T, _ *fixture, next runtime.RouteIntent) runtime.VerifiedEnvelope {
		return verified(t, next, work.ActionRunBuild)
	})},
	{"CT-EDGE-01", "GHSA-q7rg-2j7p-83gp", func(t *testing.T, f *fixture, _ runtime.LastKnownRoute, next runtime.RouteIntent) error {
		_, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, next)
		return err
	}},
	{"CT-EDGE-01", "GHSA-q9qw-ch66-5hw3", hostname("*.example.test")},
	{"CT-EDGE-01", "GHSA-xmmr-fhf3-cwwj", backend("web.default.svc")},
	{"CT-POL-01", "GHSA-478p-cx3j-hghc", hostname("app.example.test`) || Host(`admin.example.test")},
	{"CT-POL-01", "GHSA-ggqh-98fj-8mg9", hostname("app.example.test;reload")},
	{"CT-POL-01", "GHSA-q7rg-2j7p-83gp", prepareWith(func(intent *runtime.RouteIntent) { intent.Resource.ID = work.ID{} })},
	{"CT-POL-01", "GHSA-q9qw-ch66-5hw3", hostname("app.example.test/../../certs")},
	{"CT-POL-01", "GHSA-xmmr-fhf3-cwwj", backend("127.0.0.1")},
	{"CT-VOL-01", "GHSA-ggqh-98fj-8mg9", hostname("../dynamic/include")},
	{"CT-VOL-01", "GHSA-h8q2-p3w4-m3mr", applyWith(func(t *testing.T, f *fixture, next runtime.RouteIntent) runtime.VerifiedEnvelope {
		if err := f.renderer.root.Remove(stagedPath(next.Resource)); err != nil {
			t.Fatal(err)
		}
		if err := f.renderer.root.Symlink(filepath.Join(t.TempDir(), "upload.yml"), stagedPath(next.Resource)); err != nil {
			t.Fatal(err)
		}
		return verified(t, next, work.ActionApplyRoute)
	})},
	{"CT-VOL-01", "GHSA-j6qq-xg73-ghqg", hostname("certs/app.example.test")},
	{"CT-VOL-01", "GHSA-q7rg-2j7p-83gp", hostname("app.example.test%2f..%2fdynamic")},
	{"CT-VOL-01", "GHSA-q9qw-ch66-5hw3", hostname("/etc/ssl/app.example.test")},
}

func TestCriticalAdvisoryRoutes(t *testing.T) {
	for _, tc := range advisoryRoutes {
		t.Run(tc.suite+"/"+tc.id, func(t *testing.T) {
			f := newFixture(t)
			current := fixtureIntent(1, "10.2.0.1")
			prepared := f.prepare(t, runtime.LastKnownRoute{}, current)
			if _, err := f.apply(t, prepared, current); err != nil {
				t.Fatalf("control route rejected: %v", err)
			}
			active, names := f.watched(t, current.Resource)
			err := tc.attack(t, f, knownHandle(prepared), fixtureIntent(2, "10.2.0.2"))
			if !errors.Is(err, ErrRoute) {
				t.Fatalf("route candidate accepted: %v", err)
			}
			after, remaining := f.watched(t, current.Resource)
			if !bytes.Equal(after, active) || !slices.Equal(remaining, names) {
				t.Fatalf("rejected route changed watched files: %v", remaining)
			}
			t.Logf("route rejected (%v); watched files %v unchanged", err, remaining)
		})
	}
}
