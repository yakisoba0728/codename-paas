package traefik

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestBoundRouteSurvivesRestartAndRejectsMismatchedTransition(t *testing.T) {
	f := &fixture{directory: t.TempDir()}
	if err := os.Chmod(f.directory, 0o700); err != nil {
		t.Fatal(err)
	}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{1}, AgentID: work.ID{2}}
	key := work.WorkKey{InstallationID: work.ID{3}, OrganizationID: work.ID{4}, OperationID: work.ID{5}, TargetID: target.TargetID}
	loaded := []string{"http://10.2.0.1:8080"}
	opts := Options{Target: target, Installation: key.InstallationID, EntryPoint: "web", ProbeTimeout: time.Second,
		LoadedBackends: func(context.Context, runtime.ResourceRef, runtime.ApprovedHostname, string) ([]string, error) {
			return slices.Clone(loaded), nil
		},
		BackendProbe: func(context.Context, runtime.ApprovedEndpoint, string) (int, error) { return 200, nil },
	}
	ctx := t.Context()
	renderer, err := New(ctx, f.directory, f.probe, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		closeTransitionRenderer(t, renderer)
	}()
	intent := fixtureIntent(1, "10.2.0.1")
	intent.Backends[0].Port = 8080
	legacy := intent
	apply := func(intent work.RouteIntent, expected work.Digest) error {
		t.Helper()
		envelope, err := work.BindVerifiedEnvelope(key, target, work.EdgeRouteAction{
			Intent: intent, ExpectedTransition: expected, Profile: "edge",
		}, work.Digest{1})
		if err != nil {
			return err
		}
		_, err = renderer.ApplySigned(ctx, envelope)
		return err
	}
	if err := apply(legacy, work.Digest{}); err != nil {
		t.Fatal(err)
	}
	if refs, err := renderer.OwnedRoutes(ctx); err != nil || len(refs) != 0 {
		t.Fatalf("legacy route was eligible for adoption: %v, %v", refs, err)
	}
	intent.Resource.Generation++
	intent.Resource.Fence++
	intent.Group = work.ID{6}
	intent.Backends[0].Binding = work.RouteBackendBinding{ID: work.ID{7}, Revision: work.ID{8}, Placement: work.ID{9}, Target: work.ID{10}}
	if err := apply(intent, work.Digest{}); err != nil {
		t.Fatal(err)
	}
	closeTransitionRenderer(t, renderer)
	target.AgentID = work.ID{11}
	opts.Target = target
	renderer, err = New(ctx, f.directory, f.probe, opts)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := renderer.OwnedRoutes(ctx)
	if err != nil || !slices.Equal(refs, []runtime.ResourceRef{intent.Resource}) {
		t.Fatalf("replacement did not find its bound route: %v, %v", refs, err)
	}
	see := func(want bool) {
		t.Helper()
		got, err := renderer.ObserveLocal(ctx, intent.Resource)
		if err != nil || (got.Transition != nil) != want {
			t.Fatalf("transition evidence eligibility = %v, err = %v", got.Transition != nil, err)
		}
	}
	see(true)
	next := intent
	next.Resource.Generation++
	next.Resource.Fence++
	want, err := workcodec.RouteTransitionDigest(workcodec.RouteTransition(intent))
	if err != nil {
		t.Fatal(err)
	}
	assertTransitionPreserved(t, renderer, intent.Resource, func() {
		if err := apply(next, work.Digest{99}); !errors.Is(err, ErrRoute) {
			t.Fatalf("mismatched digest reached publication: %v", err)
		}
		loaded = []string{"http://10.2.0.8:8080"}
		see(false)
		if err := apply(next, want); !errors.Is(err, ErrRoute) {
			t.Fatalf("foreign loaded backend reached publication: %v", err)
		}
	})
	loaded[0] = "http://10.2.0.1:8080"
	if err := apply(next, want); err != nil {
		t.Fatal(err)
	}
}

func assertTransitionPreserved(t *testing.T, r *Renderer, ref runtime.ResourceRef, attempt func()) {
	t.Helper()
	before, err := r.readRegular(activePath(ref))
	if err != nil {
		t.Fatal(err)
	}
	attempt()
	after, err := r.readRegular(activePath(ref))
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("a failed transition changed the watched configuration: %v", err)
	}
}

func closeTransitionRenderer(t *testing.T, r *Renderer) {
	t.Helper()
	if r != nil {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}
}
