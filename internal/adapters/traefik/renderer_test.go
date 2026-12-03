package traefik

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type action struct {
	kind   work.ActionKind
	intent runtime.RouteIntent
}

func (a action) Kind() work.ActionKind            { return a.kind }
func (a action) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (a action) RouteIntent() runtime.RouteIntent { return a.intent }

func fixtureIntent(version work.Generation, ip string) runtime.RouteIntent {
	return runtime.RouteIntent{
		Resource: runtime.ResourceRef{ID: work.ID{1}, Generation: version, Fence: work.ResourceFence(version)},
		Hostname: "app.example.test",
		Backends: []runtime.ApprovedEndpoint{{Host: ip, Port: 8080}},
	}
}

func verified(t *testing.T, intent runtime.RouteIntent, kind work.ActionKind) runtime.VerifiedEnvelope {
	t.Helper()
	return verifiedStep(t, intent, kind, 0)
}

func verifiedStep(t *testing.T, intent runtime.RouteIntent, kind work.ActionKind, step work.StepNumber) runtime.VerifiedEnvelope {
	t.Helper()
	key := runtime.WorkKey{Step: step, InstallationID: work.ID{1}, OrganizationID: work.ID{2}, OperationID: work.ID{4}, TargetID: work.ID{3}}
	target := runtime.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: work.ID{5}}
	envelope, err := runtime.BindVerifiedEnvelope(key, target, action{kind, intent}, work.Digest{1})
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

type fixture struct {
	renderer  *Renderer
	directory string
	block     string
	status    int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{directory: t.TempDir()}
	if err := os.Chmod(f.directory, 0o700); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	t.Cleanup(func() {
		if err := f.renderer.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func (f *fixture) open(t *testing.T) {
	t.Helper()
	r, err := New(t.Context(), f.directory, f.probe, Options{
		BackendProbe: func(context.Context, runtime.ApprovedEndpoint, string) (int, error) { return 200, nil },
		EntryPoint:   "web", ReservedHosts: []runtime.ApprovedHostname{"admin.example.test"}, ProbeTimeout: 55 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.renderer = r
}

func (f *fixture) probe(_ context.Context, host runtime.ApprovedHostname) (ProbeResponse, error) {
	ref := fixtureIntent(1, "10.2.0.1").Resource
	root, err := os.OpenRoot(f.directory)
	if err != nil {
		return ProbeResponse{}, err
	}
	data, err := root.ReadFile(activePath(ref))
	err = errors.Join(err, root.Close())
	if errors.Is(err, fs.ErrNotExist) {
		return ProbeResponse{StatusCode: 404}, nil
	}
	if err != nil {
		return ProbeResponse{}, err
	}
	var config document
	if err := json.Unmarshal(data, &config); err != nil {
		return ProbeResponse{}, err
	}
	key := routeName(ref)
	if config.HTTP.Routers[key].Rule != "Host(`"+string(host)+"`)" {
		return ProbeResponse{StatusCode: 404}, nil
	}
	revision := strings.TrimPrefix(config.HTTP.Routers[key].Service, key+"-")
	if f.status != 0 && revision == f.block {
		return ProbeResponse{StatusCode: f.status, Revision: revision}, nil
	}
	return ProbeResponse{StatusCode: 200, Revision: revision}, nil
}

func (f *fixture) prepare(t *testing.T, last runtime.LastKnownRoute, intent runtime.RouteIntent) runtime.PreparedRoute {
	t.Helper()
	prepared, err := f.renderer.Prepare(t.Context(), last, intent)
	if err != nil {
		t.Fatal(err)
	}
	return prepared
}

func (f *fixture) apply(t *testing.T, prepared runtime.PreparedRoute, intent runtime.RouteIntent) (runtime.RouteReceipt, error) {
	t.Helper()
	return f.renderer.Apply(t.Context(), verified(t, intent, work.ActionApplyRoute), prepared)
}

func knownHandle(prepared runtime.PreparedRoute) runtime.LastKnownRoute {
	return runtime.LastKnownRoute(prepared)
}

func TestTunnelRolloutConfirmPublicBeforeReplacingLastKnown(t *testing.T) {
	f := &fixture{directory: t.TempDir()}
	if err := os.Chmod(f.directory, 0o700); err != nil {
		t.Fatal(err)
	}
	var hosts []runtime.ApprovedHostname
	status := 502
	r, err := New(t.Context(), f.directory, f.probe, Options{
		BackendProbe: func(context.Context, runtime.ApprovedEndpoint, string) (int, error) { return 200, nil },
		EntryPoint:   "tunnel", ConfirmRolloutPublic: true,
		PublicProbe: func(_ context.Context, host runtime.ApprovedHostname) (ProbeResponse, error) {
			hosts = append(hosts, host)
			return ProbeResponse{StatusCode: status}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.renderer = r
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})

	apply := func(last runtime.LastKnownRoute, intent runtime.RouteIntent, step work.StepNumber) (runtime.PreparedRoute, error) {
		prepared := f.prepare(t, last, intent)
		_, err := r.Apply(t.Context(), verifiedStep(t, intent, work.ActionApplyRoute, step), prepared)
		return prepared, err
	}
	initial := fixtureIntent(1, "10.2.0.1")
	if _, err := apply(runtime.LastKnownRoute{}, initial, work.FirstRolloutRouteStep); !errors.Is(err, runtime.ErrRouteRestored) {
		t.Fatalf("unreachable first rollout did not restore the empty route: %v", err)
	}
	if response, err := f.probe(t.Context(), initial.Hostname); err != nil || response.StatusCode != 404 {
		t.Fatalf("unconfirmed first rollout was left published: %+v %v", response, err)
	}
	staged, err := apply(runtime.LastKnownRoute{}, initial, 2)
	if err != nil || len(hosts) != 1 {
		t.Fatalf("exposure staging must permit pending public DNS: %v, probes=%v", err, hosts)
	}

	next := fixtureIntent(2, "10.2.0.2")
	if _, err := apply(knownHandle(staged), next, work.FirstRolloutRouteStep); !errors.Is(err, runtime.ErrRouteRestored) {
		t.Fatalf("public failure did not restore the old route: %v", err)
	}
	known, err := r.LastKnownRoute(t.Context(), initial.Resource.ID)
	if err != nil || known != knownHandle(staged) {
		t.Fatalf("public failure changed the last known route: %+v %v", known, err)
	}
	status = 200
	nextStep, err := apply(known, next, work.FirstRolloutRouteStep)
	if err != nil || len(hosts) != 3 || hosts[0] != initial.Hostname || hosts[1] != next.Hostname || hosts[2] != next.Hostname {
		t.Fatalf("successful shift must verify the approved public host: %v, probes=%v", err, hosts)
	}
	known, err = r.LastKnownRoute(t.Context(), next.Resource.ID)
	if err != nil || known != knownHandle(nextStep) {
		t.Fatalf("public success did not confirm the new route: %+v %v", known, err)
	}
}

func TestApplyAndObserve(t *testing.T) {
	f := newFixture(t)
	initial := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, initial)
	if _, err := f.renderer.readRegular(activePath(initial.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Prepare changed the watched directory: %v", err)
	}
	receipt, err := f.apply(t, prepared, initial)
	if err != nil || receipt.AppliedAt.IsZero() || receipt.Resource != initial.Resource {
		t.Fatalf("receipt=%+v, error=%v", receipt, err)
	}

	if err := f.renderer.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(t)

	observation, err := f.renderer.Observe(t.Context(), initial.Resource)
	if err != nil || !observation.ReadyAt.After(receipt.AppliedAt) || observation.Resource != initial.Resource {
		t.Fatalf("observation=%+v, error=%v", observation, err)
	}
	replayed, err := f.apply(t, prepared, initial)
	if err != nil || replayed != receipt {
		t.Fatalf("replayed receipt=%+v, error=%v", replayed, err)
	}

	newer := fixtureIntent(2, "10.2.0.2")
	f.prepare(t, knownHandle(prepared), newer)
	observation, err = f.renderer.Observe(t.Context(), newer.Resource)
	if err != nil || !observation.ReadyAt.IsZero() {
		t.Fatalf("staged route was observed ready: %+v, %v", observation, err)
	}
}

func TestProbeFailureRestoresLastKnown(t *testing.T) {
	f := newFixture(t)
	initial := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, initial)
	if _, err := f.apply(t, prepared, initial); err != nil {
		t.Fatal(err)
	}
	candidate := fixtureIntent(2, "10.2.0.2")
	candidate.Hostname = "new.example.test"
	f.failProbe(t, candidate)
	failed := f.prepare(t, knownHandle(prepared), candidate)
	receipt, err := f.apply(t, failed, candidate)
	if !errors.Is(err, context.DeadlineExceeded) || receipt.AppliedAt.IsZero() {
		t.Fatalf("receipt=%+v, error=%v", receipt, err)
	}
	observation, err := f.renderer.Observe(t.Context(), initial.Resource)
	if err != nil || observation.ReadyAt.IsZero() {
		t.Fatalf("restored observation=%+v, error=%v", observation, err)
	}
	removed, err := f.probe(t.Context(), candidate.Hostname)
	if err != nil || removed.StatusCode != 404 {
		t.Fatalf("failed candidate hostname still routed: %+v, %v", removed, err)
	}

	f.status = 0
	retry := f.prepare(t, knownHandle(prepared), candidate)
	if _, err := f.apply(t, retry, candidate); err != nil {
		t.Fatal(err)
	}
	stale := f.prepare(t, knownHandle(retry), initial)
	if _, err := f.apply(t, stale, initial); !errors.Is(err, ErrRoute) {
		t.Fatalf("stale apply got %v", err)
	}
}

func (f *fixture) failProbe(t *testing.T, intent runtime.RouteIntent) {
	t.Helper()
	config, err := f.renderer.render(intent)
	if err != nil {
		t.Fatal(err)
	}
	f.block, f.status = config.Revision, 503
}

func TestFirstApplyFailureRemovesCandidate(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	f.failProbe(t, intent)
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v", err)
	}
	if _, err := f.renderer.readRegular(activePath(intent.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed candidate remains active: %v", err)
	}
	f.prepare(t, runtime.LastKnownRoute{}, intent)
}

func TestApplyRejectsDifferentActionAndStagedBytes(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	wrongAction := verified(t, intent, work.ActionRunBuild)
	if _, err := f.renderer.Apply(t.Context(), wrongAction, prepared); !errors.Is(err, ErrRoute) {
		t.Fatalf("wrong action: %v", err)
	}
	other := fixtureIntent(1, "10.3.0.1")
	if _, err := f.apply(t, prepared, other); !errors.Is(err, ErrRoute) {
		t.Fatalf("different signed intent: %v", err)
	}
	if err := f.renderer.root.WriteFile(stagedPath(intent.Resource), []byte("wrong"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.apply(t, prepared, intent); !errors.Is(err, ErrRoute) {
		t.Fatalf("modified candidate: %v", err)
	}
	if _, err := f.renderer.readRegular(activePath(intent.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("modified candidate changed the watched directory: %v", err)
	}
}

func TestPrepareRejectsInvalidInput(t *testing.T) {
	f := newFixture(t)
	for _, host := range []runtime.ApprovedHostname{
		"app.test`)", "../app.test", "admin.example.test", "UPPER.test", "app.test:443",
		"*.test", "app..test", "-app.test", "127.0.0.1",
	} {
		intent := fixtureIntent(1, "10.2.0.1")
		intent.Hostname = host
		if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, intent); !errors.Is(err, ErrRoute) {
			t.Errorf("hostname %q: %v", host, err)
		}
	}
	for _, ip := range []string{"localhost", "192.168.1.2/path", "169.254.169.254", "127.0.0.1", "100.100.100.200", "::ffff:10.2.0.1", "fd01::1%eth0"} {
		if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, fixtureIntent(1, ip)); !errors.Is(err, ErrRoute) {
			t.Errorf("backend %q: %v", ip, err)
		}
	}
}

func TestValidationAndPreparePreconditions(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "fd00::10")
	if got := f.renderer.Validate(intent, runtime.CapabilitySet{Runtime: work.RuntimeKubernetes}); len(got) != 1 || got[0].Field != "runtime" {
		t.Fatalf("runtime diagnostics: %v", got)
	}
	invalidIntent := intent
	invalidIntent.Resource.ID = work.ID{}
	invalidIntent.Backends = nil
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, invalidIntent); !errors.Is(err, ErrRoute) {
		t.Fatalf("invalid resource: %v", err)
	}
	invalidIntent.Resource = intent.Resource
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, invalidIntent); !errors.Is(err, ErrRoute) {
		t.Fatalf("empty backends: %v", err)
	}
	invalidIntent.Backends = []runtime.ApprovedEndpoint{intent.Backends[0], intent.Backends[0]}
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, invalidIntent); !errors.Is(err, ErrRoute) {
		t.Fatalf("duplicate backends: %v", err)
	}
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{Resource: intent.Resource}, intent); !errors.Is(err, ErrRoute) {
		t.Fatalf("incorrect last known route: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.renderer.Prepare(ctx, runtime.LastKnownRoute{}, intent); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled prepare: %v", err)
	}
}

func TestUnsafeDirectoriesAndFiles(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "link")
	if err := os.Symlink(t.TempDir(), symlink); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	for _, path := range []string{symlink, directory + "/../", "relative"} {
		if _, err := New(t.Context(), path, f.probe, Options{EntryPoint: "web"}); !errors.Is(err, ErrRoute) {
			t.Errorf("unsafe directory %q: %v", path, err)
		}
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(directory, watchDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := New(t.Context(), directory, f.probe, Options{EntryPoint: "web"}); !errors.Is(err, ErrRoute) {
		t.Fatalf("watch directory symlink: %v", err)
	}
	intent := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if err := f.renderer.root.Remove(stagedPath(intent.Resource)); err != nil {
		t.Fatal(err)
	}
	if err := f.renderer.root.Symlink(symlink, stagedPath(intent.Resource)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.apply(t, prepared, intent); !errors.Is(err, ErrRoute) {
		t.Fatalf("staged symlink: %v", err)
	}
}

func TestCorruptLastKnownStateRefusesReplacement(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	for _, data := range [][]byte{[]byte("{"), []byte("{}")} {
		if err := f.renderer.root.WriteFile(knownPath(intent.Resource), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, intent); err == nil {
			t.Fatal("corrupt state was treated as an absent route")
		}
	}
}

func TestFailedRenameCleansTemporaryFile(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	if err := f.renderer.root.Mkdir(stagedPath(intent.Resource), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, intent); err == nil {
		t.Fatal("candidate renamed over a directory")
	}
	entries, err := fs.ReadDir(f.renderer.root.FS(), stageDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary candidate remains: %v, %v", entries, err)
	}
}

func TestHostConflictBetweenPreparedRoutes(t *testing.T) {
	f := newFixture(t)
	first := fixtureIntent(1, "10.2.0.1")
	second := fixtureIntent(1, "10.2.0.2")
	second.Resource.ID = work.ID{2}
	a := f.prepare(t, runtime.LastKnownRoute{}, first)
	b := f.prepare(t, runtime.LastKnownRoute{}, second)
	if _, err := f.apply(t, a, first); err != nil {
		t.Fatal(err)
	}
	if _, err := f.apply(t, b, second); !errors.Is(err, ErrRoute) {
		t.Fatalf("second route claimed an occupied hostname: %v", err)
	}
	if _, err := f.renderer.readRegular(activePath(second.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("second route changed watched directory: %v", err)
	}
}

func TestStartRestoresConfirmedRoutesAfterInterruptedApply(t *testing.T) {
	f := newFixture(t)
	initial := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, initial)
	if _, err := f.apply(t, prepared, initial); err != nil {
		t.Fatal(err)
	}

	next := fixtureIntent(2, "10.2.0.2")
	f.prepare(t, knownHandle(prepared), next)
	if err := f.renderer.root.Rename(stagedPath(next.Resource), activePath(next.Resource)); err != nil {
		t.Fatal(err)
	}
	orphan := fixtureIntent(1, "10.3.0.1")
	orphan.Resource.ID = work.ID{2}
	orphan.Hostname = "orphan.example.test"
	f.prepare(t, runtime.LastKnownRoute{}, orphan)
	if err := f.renderer.root.Rename(stagedPath(orphan.Resource), activePath(orphan.Resource)); err != nil {
		t.Fatal(err)
	}

	if err := f.renderer.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(t)

	observation, err := f.renderer.Observe(t.Context(), initial.Resource)
	if err != nil || observation.ReadyAt.IsZero() {
		t.Fatalf("last known route did not recover: %+v, %v", observation, err)
	}
	if _, err := f.renderer.readRegular(activePath(orphan.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unconfirmed first route remains watched: %v", err)
	}
	orphan.Hostname = initial.Hostname
	if _, err := f.renderer.Prepare(t.Context(), runtime.LastKnownRoute{}, orphan); !errors.Is(err, ErrRoute) {
		t.Fatalf("restart lost hostname ownership: %v", err)
	}
}

func TestRouteProbeAcceptsNon5xxOnlyForExpectedRevision(t *testing.T) {
	for _, tc := range []struct {
		status   int
		observed string
		expected string
		ready    bool
	}{
		{199, "candidate", "candidate", false},
		{200, "candidate", "candidate", true},
		{302, "candidate", "candidate", true},
		{404, "candidate", "candidate", true},
		{499, "candidate", "candidate", true},
		{500, "candidate", "candidate", false},
		{404, "previous", "candidate", false},
		{404, "", "candidate", false},
		{404, "", "", true},
		{404, "candidate", "", false},
	} {
		if got := matches(ProbeResponse{StatusCode: tc.status, Revision: tc.observed}, tc.expected); got != tc.ready {
			t.Errorf("probe %+v: ready=%v", tc, got)
		}
	}
}

func TestRenderHTTP01Resolver(t *testing.T) {
	r := &Renderer{entryPoint: "websecure", acmeResolver: "codename"}
	config, err := r.render(fixtureIntent(1, "10.2.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config.Document), "customResponseHeaders") {
		t.Fatal("the public route must preserve the workload's response headers")
	}
	var body document
	if err := json.Unmarshal(config.Document, &body); err != nil {
		t.Fatal(err)
	}
	for _, route := range body.HTTP.Routers {
		if route.TLS == nil || route.TLS.CertResolver != "codename" {
			t.Fatal("HTTPS router did not request its named ACME resolver")
		}
	}
}

func TestLocalObservationSurvivesPublicProbeFailure(t *testing.T) {
	f := newFixture(t)
	f.renderer.publicProbe = func(context.Context, runtime.ApprovedHostname) (ProbeResponse, error) {
		return ProbeResponse{}, errors.New("public DNS is unavailable")
	}
	intent := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); err != nil {
		t.Fatal(err)
	}
	local, err := f.renderer.ObserveLocal(t.Context(), intent.Resource)
	if err != nil || local.ReadyAt.IsZero() {
		t.Fatalf("local route was not confirmed: %+v, %v", local, err)
	}
	public, err := f.renderer.Observe(t.Context(), intent.Resource)
	if err != nil || !public.ReadyAt.IsZero() {
		t.Fatalf("failed public probe was recorded as ready: %+v, %v", public, err)
	}
}

func TestHealthRefreshPreservesRouteRemoval(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); err != nil {
		t.Fatal(err)
	}
	samples := f.renderer.refreshHealth(t.Context(), nil)
	if _, ok := samples[prepared]; !ok {
		t.Fatal("active route was not sampled")
	}
	removal := fixtureIntent(2, "10.2.0.1")
	removal.Backends = nil
	f.renderer.mu.Lock()
	_, err := f.renderer.removeRoute(t.Context(), removal)
	f.renderer.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if samples := f.renderer.refreshHealth(t.Context(), samples); len(samples) != 0 {
		t.Fatalf("removed route still has health samples: %v", samples)
	}
	if _, err := f.renderer.root.Lstat(activePath(removal.Resource)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removed route has an active file: %v", err)
	}
}
