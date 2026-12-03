package kubernetes

import (
	"errors"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestFirstBindingParksServiceWithinConnectorRole(t *testing.T) {
	c := newShiftCluster(t, 300*time.Millisecond)
	first := guardedRevision()
	first.Stage = runtime.KubernetesShift
	failed := c.addRevision(first)
	c.withheld[first.RevisionID.String()] = true
	for attempt := range 2 {
		if err := c.executor.applyRevision(t.Context(), first); !errors.Is(err, errcode.RUN002) {
			t.Fatalf("failed first binding, attempt %d: %v", attempt, err)
		}
	}
	stamp := c.executor.metadata(first.Ref)
	parked := c.service(stamp.Name)
	if _, deletes := c.counts(first.RevisionID); parked.UID != stableServiceUID || deletes != 0 || c.exists(failed) ||
		parked.Spec.Selector[revisionKey] != unboundRevision || parked.Annotations[failedSwitchKey] != first.RevisionID.String() {
		t.Fatalf("failed first binding was not parked within the connector Role: deletes=%d %+v", deletes, parked)
	}
	if _, active, err := c.executor.activeRevision(t.Context(), stamp); err != nil || active != nil {
		t.Fatalf("parked Service reported an active revision: %v", err)
	}
	if err := c.executor.applyRoute(t.Context(), runtime.KubernetesRouteSpec{Ref: first.Ref, RevisionID: first.RevisionID}); !errors.Is(err, ErrBackend) {
		t.Fatalf("route to a parked Service: %v", err)
	}
	direct := first
	direct.Stage = 0
	if err := c.executor.applyRevision(t.Context(), direct); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("direct apply bound a parked Service: %v", err)
	}

	next := first
	next.RevisionID, next.Ref.Generation, next.Ref.Fence = work.ID{10}, 2, 2
	c.addRevision(next)
	if err := c.executor.applyRevision(t.Context(), next); err != nil {
		t.Fatalf("next first binding: %v", err)
	}
	bound := c.service(stamp.Name)
	if _, deletes := c.counts(next.RevisionID); bound.UID != stableServiceUID || deletes != 0 ||
		bound.Spec.Selector[revisionKey] != next.RevisionID.String() || bound.Annotations[initialBindingKey] != "" || bound.Annotations[failedSwitchKey] != "" {
		t.Fatalf("parked Service was not reused: %+v", bound)
	}
	if _, active, err := c.executor.activeRevision(t.Context(), c.executor.metadata(next.Ref)); err != nil || active == nil ||
		active.Annotations[revisionKey] != next.RevisionID.String() {
		t.Fatalf("rebound Service did not report the new revision: %v", err)
	}
}

func TestFirstBindingResumesOrReplacesUnconfirmedBinding(t *testing.T) {
	crashed := guardedRevision()
	crashed.Stage = runtime.KubernetesShift
	newer := crashed
	newer.RevisionID, newer.Ref.Generation, newer.Ref.Fence = work.ID{10}, 2, 2
	for _, shift := range []runtime.KubernetesRevisionSpec{crashed, newer} {
		t.Run(shift.RevisionID.String(), func(t *testing.T) {
			c := newShiftCluster(t, 5*time.Second)
			abandoned := c.addRevision(crashed)
			if shift.RevisionID != crashed.RevisionID {
				c.addRevision(shift)
			}
			unconfirmed := service(c.executor.metadata(crashed.Ref), abandoned, portsForDeployment(abandoned))
			unconfirmed.UID = stableServiceUID
			unconfirmed.Annotations[initialBindingKey] = crashed.RevisionID.String()
			c.add(unconfirmed)
			if err := c.executor.applyRevision(t.Context(), shift); err != nil {
				t.Fatal(err)
			}
			bound := c.service(unconfirmed.Name)
			if bound.UID != stableServiceUID || bound.Spec.Selector[revisionKey] != shift.RevisionID.String() ||
				bound.Annotations[initialBindingKey] != "" || c.exists(abandoned) != (shift.RevisionID == crashed.RevisionID) {
				t.Fatalf("unconfirmed first binding was not resolved: %+v", bound)
			}
		})
	}
}

// A first binding that fails reports a rejection only once the Service is
// parked and the candidate is gone. Otherwise its effect is unknown.
func TestFirstBindingThatCannotParkIsUnknown(t *testing.T) {
	for name, fail := range map[string]struct{ verb, resource string }{
		"the Service stays bound": {"update", "services"},
		"the candidate remains":   {"delete", "deployments"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newShiftCluster(t, 300*time.Millisecond)
			first := guardedRevision()
			first.Stage = runtime.KubernetesShift
			c.addRevision(first)
			c.withheld[first.RevisionID.String()] = true
			c.client.PrependReactor(fail.verb, fail.resource, func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
				if update, ok := action.(k8stesting.UpdateAction); ok && update.GetObject().(*core.Service).Spec.Selector[revisionKey] != unboundRevision {
					return false, nil, nil
				}
				return true, nil, apierrors.NewServiceUnavailable("the API server went away")
			})
			if err := c.executor.applyRevision(t.Context(), first); errcode.Of(err) != errcode.WORK002 {
				t.Fatalf("a first binding left in place was reported as settled: %v", err)
			}
		})
	}
}
