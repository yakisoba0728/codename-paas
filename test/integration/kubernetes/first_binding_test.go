//go:build integration

package kubernetes_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	discovery "k8s.io/api/discovery/v1"
	"k8s.io/client-go/rest"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
)

// TestFirstBindingRollbackOnK3s fails a first SHIFT under the connector Role,
// which grants no services delete. The Service is parked rather than removed
// and the next first binding reuses it.
func TestFirstBindingRollbackOnK3s(t *testing.T) {
	fixture := openConnector(t)
	shareCluster(t)
	namespace, admin, connector := fixture.namespace, fixture.admin, fixture.connector
	config := runtimeConfig(t, admin, namespace)
	config.RolloutTimeout = 4 * time.Second
	hidden := &hiddenSlices{}
	executor, err := adapter.New(hiddenSliceConfig(fixture.restricted, hidden), config)
	check(t, err)
	app := fixturePlacement(config.Target)
	app.Resource.ID, app.ApplicationID, app.RevisionID = work.ID{93}, work.ID{93}, work.ID{94}
	app.Kubernetes.Hostname = ""
	plan := stage(t, executor, config, app)
	waitForCandidatePods(t, admin, namespace, app.RevisionID)
	shift := signedRevision(t, config, plan.Actions[1].(runtime.KubernetesRevision).Spec())
	hidden.on.Store(true)
	for attempt := range 2 {
		receipt, err := executor.Apply(t.Context(), shift)
		if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
			t.Fatalf("unserved first binding, attempt %d: %+v %v (cause: %v)", attempt, receipt, err, errors.Unwrap(err))
		}
	}
	parked := readService(t, connector, namespace, app.Resource)
	if parked.Spec.Selector[revisionLabel] != "unbound" || parked.Annotations["codename.example/failed-switch"] != app.RevisionID.String() {
		t.Fatalf("failed first binding was not parked: selector=%v annotations=%v", parked.Spec.Selector, parked.Annotations)
	}
	waitDeleted(t, connector, namespace, app.RevisionID)
	waitForSlices(t, t.Context(), admin, namespace, parked.Name, func(parts []discovery.EndpointSlice) bool {
		return !slices.ContainsFunc(parts, func(part discovery.EndpointSlice) bool { return len(part.Endpoints) != 0 })
	})
	observation, err := executor.Observe(t.Context(), config.Target, app.Resource)
	if err != nil || observation.RevisionID != (work.ID{}) || !slices.Contains(observation.Conditions, work.ResourceMissing) {
		t.Fatalf("parked Service reported a revision: %+v %v", observation, err)
	}
	assertParkedRouteRejected(t, executor, config, app, observation)

	hidden.on.Store(false)
	config.RolloutTimeout = 20 * time.Second
	executor, err = adapter.New(fixture.restricted, config)
	check(t, err)
	next := nextPlacement(app, work.ID{95})
	shiftPlan(t, executor, config, next, runtime.ID{})
	bound := readService(t, connector, namespace, next.Resource)
	if bound.UID != parked.UID || bound.Spec.Selector[revisionLabel] != next.RevisionID.String() ||
		bound.Annotations["codename.example/initial-binding"] != "" || bound.Annotations["codename.example/failed-switch"] != "" {
		t.Fatalf("next first binding did not reuse the parked Service: selector=%v annotations=%v", bound.Spec.Selector, bound.Annotations)
	}
}

func assertParkedRouteRejected(t *testing.T, executor *adapter.Executor, config adapter.Config, app runtime.ResolvedPlacement, observation runtime.Observation) {
	t.Helper()
	settings := *app.Kubernetes
	settings.Hostname = hostname
	app.Kubernetes = &settings
	plan, err := (planner.Planner{}).Plan(app, observation)
	check(t, err)
	route := plan.Actions[len(plan.Actions)-1]
	if route.Kind() != work.ActionApplyRoute {
		t.Fatalf("expected a route action, got %v", route.Kind())
	}
	receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, route))
	if !errors.Is(err, adapter.ErrBackend) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("route to a parked Service: %+v %v", receipt, err)
	}
}

// hiddenSlices empties EndpointSlice lists while on, so serving evidence for
// the first binding never forms.
type hiddenSlices struct {
	next http.RoundTripper
	on   atomic.Bool
}

func hiddenSliceConfig(limited *rest.Config, hidden *hiddenSlices) *rest.Config {
	config := rest.CopyConfig(limited)
	config.ContentType, config.AcceptContentTypes = "application/json", "application/json"
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		hidden.next = next
		return hidden
	})
	return config
}

func (h *hiddenSlices) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := h.next.RoundTrip(req)
	if err != nil || !h.on.Load() || !strings.HasSuffix(req.URL.Path, "/endpointslices") || res.StatusCode != http.StatusOK {
		return res, err
	}
	var list discovery.EndpointSliceList
	err = json.NewDecoder(res.Body).Decode(&list)
	if err := errors.Join(err, res.Body.Close()); err != nil {
		return nil, err
	}
	list.Items = nil
	data, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	res.ContentLength = int64(len(data))
	res.Header.Del("Content-Length")
	return res, nil
}
