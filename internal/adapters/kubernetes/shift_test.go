package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

// replacePods swaps every Pod of the Deployment for a new ready Pod.
func (c *shiftCluster) replacePods(deployment *apps.Deployment) {
	c.t.Helper()
	pods, err := c.client.Tracker().List(podResource, podKind, deployment.Namespace)
	if err != nil {
		c.t.Fatal(err)
	}
	for _, pod := range pods.(*core.PodList).Items {
		if err := c.client.Tracker().Delete(podResource, pod.Namespace, pod.Name); err != nil {
			c.t.Fatal(err)
		}
		c.addPod(deployment)
	}
}

// restoredAt returns when an update first selected revision again after a
// failed switch.
func (c *shiftCluster) restoredAt(revision string) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, update := range c.updates {
		if update.service.Spec.Selector[revisionKey] == revision && update.service.Annotations[failedSwitchKey] != "" {
			return update.at
		}
	}
	return time.Time{}
}

// verifyBy returns the deadline the switch recorded with the candidate.
func (c *shiftCluster) verifyBy() time.Time {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, update := range c.updates {
		var previous previousService
		if err := decodeAnnotation(update.service, switchKey, &previous); err != nil {
			c.t.Fatal(err)
		}
		if !previous.VerifyBy.IsZero() {
			return previous.VerifyBy
		}
	}
	c.t.Fatal("no switch recorded VerifyBy")
	return time.Time{}
}

// switchFixture serves revision 9 behind the stable Service and stages ready
// candidate 10 for a SHIFT at generation 2.
func switchFixture(t *testing.T, timeout time.Duration) (*shiftCluster, *core.Service, runtime.KubernetesRevisionSpec, *apps.Deployment) {
	t.Helper()
	c := newShiftCluster(t, timeout)
	prior := guardedRevision()
	next := prior
	next.Stage, next.ExpectedActiveRevisionID = runtime.KubernetesShift, prior.RevisionID
	next.RevisionID, next.Ref.Generation, next.Ref.Fence = work.ID{10}, 2, 2
	previous := c.addRevision(prior)
	candidate := c.addRevision(next)
	active := service(c.executor.metadata(prior.Ref), previous, portsForDeployment(previous))
	active.UID = stableServiceUID
	c.add(active)
	return c, active, next, candidate
}

func TestShiftReobservesForeignSlicesUntilVerifyBy(t *testing.T) {
	for _, sample := range []struct {
		name         string
		timeout      time.Duration
		foreignLists int
		want         error
	}{
		{name: "foreign slice clears before the deadline", timeout: 5 * time.Second, foreignLists: 2},
		{name: "foreign slice outlives the deadline", timeout: time.Second, foreignLists: math.MaxInt, want: errcode.RUN002},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, active, shift, candidate := switchFixture(t, sample.timeout)
			c.foreign = func(revision string, list int) bool {
				return revision == shift.RevisionID.String() && list <= sample.foreignLists
			}
			if err := c.executor.applyRevision(t.Context(), shift); !errors.Is(err, sample.want) {
				t.Fatalf("SHIFT = %v, want %v", err, sample.want)
			}
			live := c.service(active.Name)
			restored := c.restoredAt(active.Spec.Selector[revisionKey])
			if sample.want == nil {
				lists, _ := c.counts(shift.RevisionID)
				if live.Spec.Selector[revisionKey] != shift.RevisionID.String() || live.Annotations[switchKey] != "" ||
					!restored.IsZero() || lists <= sample.foreignLists {
					t.Fatalf("SHIFT did not wait out the foreign slice: lists=%d restored=%v", lists, restored)
				}
				return
			}
			if deadline := c.verifyBy(); restored.IsZero() || restored.Before(deadline) || c.exists(candidate) {
				t.Fatalf("rollback at %v, before VerifyBy %v or with the candidate left", restored, deadline)
			}
		})
	}
}

// TestShiftUsesTheCandidateAnEarlierWorkPrepared runs the SHIFT as a work of
// its own after the PREPARE that staged the candidate. The candidate keeps the
// stamp of the work that made it; only a later work's candidate is stale.
func TestShiftUsesTheCandidateAnEarlierWorkPrepared(t *testing.T) {
	for _, sample := range []struct {
		name  string
		fence work.ResourceFence
		want  error
	}{
		{name: "prepared by an earlier work", fence: 3},
		{name: "prepared by a later work", fence: 1, want: errcode.RUN002},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, active, shift, _ := switchFixture(t, 5*time.Second)
			shift.Ref.Fence = sample.fence
			if err := c.executor.applyRevision(t.Context(), shift); !errors.Is(err, sample.want) {
				t.Fatalf("SHIFT at fence %d = %v, want %v", sample.fence, err, sample.want)
			}
			selected := active.Spec.Selector[revisionKey]
			if sample.want == nil {
				selected = shift.RevisionID.String()
			}
			if live := c.service(active.Name); live.Spec.Selector[revisionKey] != selected {
				t.Fatalf("SHIFT at fence %d selected %q", sample.fence, live.Spec.Selector[revisionKey])
			}
		})
	}
}

// TestResumedShiftKeepsStoredVerifyBy resumes a switch that a previous attempt
// left pending. The stored deadline decides the outcome: a resumed attempt
// never earns a fresh verification window.
func TestResumedShiftKeepsStoredVerifyBy(t *testing.T) {
	for _, sample := range []struct {
		name     string
		verifyBy time.Duration
		want     error
	}{
		{name: "before VerifyBy", verifyBy: 3 * time.Second},
		{name: "after VerifyBy", verifyBy: -time.Second, want: errcode.RUN002},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, active, shift, candidate := switchFixture(t, 5*time.Second)
			prior := active.Spec.Selector[revisionKey]
			pending := active.DeepCopy()
			if err := encodeAnnotation(pending, switchKey, previousService{
				Selector: active.Spec.Selector, Ports: active.Spec.Ports, Revision: prior,
				Candidate: deploymentTarget(candidate, shift.Replicas), VerifyBy: time.Now().Add(sample.verifyBy).UTC(),
			}); err != nil {
				t.Fatal(err)
			}
			stamp := c.executor.metadata(shift.Ref)
			pending.Spec.Selector = candidate.Spec.Selector.MatchLabels
			pending.Annotations[generationKey], pending.Annotations[fenceKey] = stamp.Annotations[generationKey], stamp.Annotations[fenceKey]
			if err := c.client.Tracker().Update(serviceResource, pending, pending.Namespace); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			if err := c.executor.applyRevision(t.Context(), shift); !errors.Is(err, sample.want) {
				t.Fatalf("resumed SHIFT = %v, want %v", err, sample.want)
			}
			selected := shift.RevisionID.String()
			if sample.want != nil {
				selected = prior
			}
			live := c.service(active.Name)
			lists, _ := c.counts(shift.RevisionID)
			if live.Spec.Selector[revisionKey] != selected || live.Annotations[switchKey] != "" || c.exists(candidate) == (sample.want != nil) ||
				(lists == 0) != (sample.want != nil) || time.Since(started) >= c.executor.rolloutTimeout() {
				t.Fatalf("resumed SHIFT selected %q after %d candidate lists in %v", live.Spec.Selector[revisionKey], lists, time.Since(started))
			}
		})
	}
}

// returnFixture switches the selector to candidate 10 and builds the shift a
// failed check signs: back to revision 9, which still drains, at a later fence
// and expecting the candidate.
func returnFixture(t *testing.T, timeout time.Duration) (*shiftCluster, *core.Service, runtime.KubernetesRevisionSpec,
	runtime.KubernetesRevisionSpec, *apps.Deployment) {
	t.Helper()
	c, active, shift, candidate := switchFixture(t, timeout)
	if err := c.executor.applyRevision(t.Context(), shift); err != nil {
		t.Fatal(err)
	}
	back := guardedRevision()
	back.Stage, back.ExpectedActiveRevisionID = runtime.KubernetesShift, shift.RevisionID
	back.Ref.Generation, back.Ref.Fence = shift.Ref.Generation, shift.Ref.Fence+2
	return c, active, shift, back, candidate
}

func TestShiftReturnsSelectorToTheReplacedRevision(t *testing.T) {
	c, active, shift, back, candidate := returnFixture(t, 5*time.Second)
	if err := c.executor.applyRevision(t.Context(), back); err != nil {
		t.Fatal(err)
	}
	live := c.service(active.Name)
	draining := map[string]time.Time{}
	if err := decodeAnnotation(live, drainKey, &draining); err != nil {
		t.Fatal(err)
	}
	if live.Spec.Selector[revisionKey] != back.RevisionID.String() || live.Annotations[selectionFromKey] != shift.RevisionID.String() ||
		draining[shift.RevisionID.String()].IsZero() || !draining[back.RevisionID.String()].IsZero() || !c.exists(candidate) {
		t.Fatalf("after the return: selector %q from %q, draining %v", live.Spec.Selector[revisionKey],
			live.Annotations[selectionFromKey], draining)
	}
	// The same work again finds the selector back and changes nothing.
	updates := c.updated()
	if err := c.executor.applyRevision(t.Context(), back); err != nil || c.updated() != updates {
		t.Fatalf("repeated return = %v after %d updates", err, c.updated()-updates)
	}
}

// The node moves the selector back only from the candidate and only to a
// revision that still serves.
func TestShiftRefusesReturnsItCannotMake(t *testing.T) {
	for _, sample := range []struct {
		name    string
		timeout time.Duration
		before  func(c *shiftCluster, active *core.Service, back runtime.KubernetesRevisionSpec)
		want    error
	}{
		{name: "a selector moved outside the work", timeout: 5 * time.Second, want: errcode.AGENT003,
			before: func(c *shiftCluster, active *core.Service, back runtime.KubernetesRevisionSpec) {
				moved := c.service(active.Name)
				moved.Spec.Selector[revisionKey] = back.RevisionID.String()
				if err := c.client.Tracker().Update(serviceResource, moved, moved.Namespace); err != nil {
					c.t.Fatal(err)
				}
			}},
		{name: "the replaced revision is gone", timeout: time.Second, want: errcode.RUN002,
			before: func(c *shiftCluster, _ *core.Service, back runtime.KubernetesRevisionSpec) {
				name := revisionDeploymentName(back.Ref.ID, back.RevisionID)
				if err := c.client.AppsV1().Deployments(c.executor.config.Namespace).Delete(c.t.Context(), name, meta.DeleteOptions{}); err != nil {
					c.t.Fatal(err)
				}
			}},
	} {
		t.Run(sample.name, func(t *testing.T) {
			c, active, _, back, candidate := returnFixture(t, sample.timeout)
			sample.before(c, active, back)
			selected, updates := c.service(active.Name).Spec.Selector[revisionKey], c.updated()
			if err := c.executor.applyRevision(t.Context(), back); !errors.Is(err, sample.want) {
				t.Fatalf("return = %v, want %v", err, sample.want)
			}
			if live := c.service(active.Name); live.Spec.Selector[revisionKey] != selected || c.updated() != updates || !c.exists(candidate) {
				t.Fatalf("a refused return selected %q after %d updates", live.Spec.Selector[revisionKey], c.updated()-updates)
			}
		})
	}
}

type replacingProbe struct{ replace func() }

func (replacingProbe) ProbePrivate(context.Context, runtime.ApprovedEndpoint) (runtime.Connectivity, error) {
	return runtime.Connectivity{}, errors.New("unexpected private probe")
}

func (p replacingProbe) ProbePublic(context.Context, runtime.ApprovedHostname, runtime.ExpectedService) (runtime.PublicProbe, error) {
	p.replace()
	return runtime.PublicProbe{Connectivity: runtime.Connectivity{Reachable: true}, TLSValid: true, StatusCode: http.StatusOK}, nil
}

func TestServingRejectsPodsReplacedDuringProbe(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced=%t", replaced), func(t *testing.T) {
			c := newShiftCluster(t, time.Second)
			spec := guardedRevision()
			deployment := c.addRevision(spec)
			active := service(c.executor.metadata(spec.Ref), deployment, portsForDeployment(deployment))
			active.UID = stableServiceUID
			c.add(active)
			c.executor.config.Probe = replacingProbe{replace: func() {
				if replaced {
					c.replacePods(deployment)
				}
			}}
			ready, err := c.executor.serving(t.Context(), c.service(active.Name), deploymentTarget(deployment, spec.Replicas), "app.test",
				runtime.ExpectedService{Resource: spec.Ref, Revision: spec.RevisionID, Path: "/"})
			if err != nil || ready == replaced {
				t.Fatalf("serving = %t, %v; Pods replaced during the probe: %t", ready, err, replaced)
			}
		})
	}
}
