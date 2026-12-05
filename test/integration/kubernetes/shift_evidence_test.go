//go:build integration

package kubernetes_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	discovery "k8s.io/api/discovery/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type shiftProbe struct {
	runtime.DataPlaneProbe
	revision work.ID
	probe    func(context.Context) (runtime.PublicProbe, error)
}

func (p shiftProbe) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, expected runtime.ExpectedService) (runtime.PublicProbe, error) {
	if expected.Revision == p.revision {
		return p.probe(ctx)
	}
	return p.DataPlaneProbe.ProbePublic(ctx, host, expected)
}

func testWrongSliceServiceOwner(t *testing.T, limited *rest.Config, admin client.Interface, config adapter.Config, current runtime.ResolvedPlacement) {
	t.Helper()
	t.Run("WrongServiceOwnerEndpointSlice", func(t *testing.T) {
		candidate := nextPlacement(current, work.ID{19})
		candidate.Resource.Generation += 4
		candidate.Resource.Fence += 4
		config.RolloutTimeout = 5 * time.Second
		read := &interleavedSlice{keep: true}
		executor, err := adapter.New(sliceReadConfig(limited, read), config)
		check(t, err)
		plan := stage(t, executor, config, candidate)
		waitForCandidatePods(t, admin, config.Namespace, candidate.RevisionID)

		service := objectName(current.Resource)
		list, err := admin.DiscoveryV1().EndpointSlices(config.Namespace).List(t.Context(), meta.ListOptions{
			LabelSelector: discovery.LabelServiceName + "=" + service,
		})
		check(t, err)
		if len(list.Items) == 0 || len(list.Items[0].OwnerReferences) != 1 {
			t.Fatal("controller-managed EndpointSlice with a Service owner is required")
		}
		stale := list.Items[0].DeepCopy()
		stale.OwnerReferences[0].UID = "old-service"
		read.stale = stale
		shift := signedRevision(t, config, plan.Actions[1].(runtime.KubernetesRevision).Spec())
		started := time.Now()
		receipt, err := executor.Apply(t.Context(), shift)
		if !read.used || !errors.Is(err, errcode.WORK002) || receipt.Outcome != runtime.OutcomeUnknown {
			t.Fatalf("wrong owner allowed confirmation: %+v %v", receipt, err)
		}
		// A stale owner may outlive the selector update, so SHIFT must keep
		// re-reading until VerifyBy instead of failing on the first list.
		if elapsed := time.Since(started); elapsed < config.RolloutTimeout {
			t.Fatalf("wrong owner ended SHIFT after %v, before the %v verification window", elapsed, config.RolloutTimeout)
		}
		assertRestoredSelection(t, admin, config.Namespace, current)
		read.stale = nil
		confirmRestoredShift(t, executor, shift, admin, current, config.Namespace)
		waitForRollout(t, executor, current)
	})
}

func confirmRestoredShift(t *testing.T, executor *adapter.Executor, failed runtime.VerifiedEnvelope, admin client.Interface, prior runtime.ResolvedPlacement, namespace string) {
	t.Helper()
	var receipt runtime.Receipt
	var result error
	err := wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 22*time.Second, true, func(ctx context.Context) (bool, error) {
		receipt, result = executor.Apply(ctx, failed)
		if errors.Is(result, errcode.WORK002) && receipt.Outcome == runtime.OutcomeUnknown {
			return false, nil
		}
		if errors.Is(result, errcode.RUN002) && receipt.Outcome == runtime.OutcomeRejected {
			return true, nil
		}
		return false, errors.Join(errors.New("unexpected rollback receipt"), result)
	})
	if err != nil {
		service := readService(t, admin, namespace, prior.Resource)
		observed, observeErr := executor.Observe(t.Context(), prior.Target, prior.Resource)
		t.Fatalf("rollback did not reconcile: receipt=%+v error=%v cause=%v; service ports=%v selector=%v; observation=%+v %v",
			receipt, result, errors.Unwrap(errors.Unwrap(result)), service.Spec.Ports, service.Spec.Selector, observed, observeErr)
	}
}

func testEmptySlicesDuringShift(t *testing.T, limited *rest.Config, admin client.Interface, config adapter.Config, current runtime.ResolvedPlacement) {
	t.Helper()
	if config.Profile != runtime.ProfileGateway {
		return // the public probe runs only for routed placements; an ingress connector issues no route
	}
	t.Run("EmptySlicesAndPreviousHTTP200", func(t *testing.T) {
		before := readService(t, admin, config.Namespace, current.Resource)
		prior, err := config.Probe.ProbePublic(t.Context(), hostname, runtime.ExpectedService{Resource: current.Resource, Revision: current.RevisionID, Path: "/"})
		check(t, err)
		if prior.StatusCode != http.StatusOK || !prior.TLSValid || !prior.Reachable {
			t.Fatalf("previous route probe: %+v", prior)
		}
		candidate := nextPlacement(current, work.ID{20})
		candidate.Resource.Generation += 6
		candidate.Resource.Fence += 6
		settings := *candidate.Kubernetes
		settings.Ports = []runtime.KubernetesPort{{Name: "http", Port: settings.Port}, {Name: "metrics", Port: 9090}}
		settings.Port = 0
		candidate.Kubernetes = &settings
		hookRan := false
		config.RolloutTimeout = 15 * time.Second
		config.Probe = shiftProbe{DataPlaneProbe: config.Probe, revision: candidate.RevisionID, probe: func(ctx context.Context) (runtime.PublicProbe, error) {
			deployment := candidateDeploymentName(t, admin, config.Namespace, candidate.RevisionID)
			scaleFixture(t, admin, config.Namespace, deployment, 0)
			waitForSlices(t, ctx, admin, config.Namespace, before.Name, func(parts []discovery.EndpointSlice) bool {
				return len(parts) != 0 && !slices.ContainsFunc(parts, func(part discovery.EndpointSlice) bool {
					return len(part.Endpoints) != 0
				})
			})
			hookRan = true
			return prior, nil
		}}
		executor, err := adapter.New(limited, config)
		check(t, err)
		plan := stage(t, executor, config, candidate)
		waitForCandidatePods(t, admin, config.Namespace, candidate.RevisionID)
		shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
		receipt, err := executor.Apply(t.Context(), signedRevision(t, config, shift))
		if !hookRan || !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
			t.Fatalf("blank endpoint evidence and old HTTP 200: hook=%t receipt=%+v error=%v", hookRan, receipt, err)
		}
		restored := readService(t, admin, config.Namespace, current.Resource)
		if !reflect.DeepEqual(restored.Spec.Ports, before.Spec.Ports) || !reflect.DeepEqual(restored.Spec.Selector, before.Spec.Selector) {
			t.Fatalf("selector and ports were not restored: %+v", restored.Spec)
		}
		waitForRollout(t, executor, current)
		t.Log("빈 슬라이스와 이전 리비전 HTTP 200 뒤 선택자·포트 복원과 실제 HTTPS 도달 확인")
	})
}

func testRecreatedPodsDuringShift(t *testing.T, limited *rest.Config, admin client.Interface, config adapter.Config, current runtime.ResolvedPlacement) {
	t.Helper()
	if os.Getenv("R3B_MATCH_NODE") == "" || config.Profile != runtime.ProfileGateway {
		return
	}
	t.Run("ReobserveReplacedPodAndInterleavedShards", func(t *testing.T) {
		candidate := nextPlacement(current, work.ID{21})
		candidate.Resource.Generation += 8
		candidate.Resource.Fence += 8
		var stale *discovery.EndpointSlice
		read := &interleavedSlice{}
		public := config.Probe
		calls := 0
		config.Probe = shiftProbe{DataPlaneProbe: public, revision: candidate.RevisionID, probe: func(ctx context.Context) (runtime.PublicProbe, error) {
			calls++
			switch calls {
			case 1:
				stale = replaceSelectedPod(t, ctx, admin, config.Namespace, objectName(candidate.Resource))
			case 2:
				read.stale = stale
			}
			return public.ProbePublic(ctx, hostname, runtime.ExpectedService{Resource: candidate.Resource, Revision: candidate.RevisionID, Path: "/"})
		}}
		executor, err := adapter.New(sliceReadConfig(limited, read), config)
		check(t, err)
		plan := stage(t, executor, config, candidate)
		deployment := candidateDeploymentName(t, admin, config.Namespace, candidate.RevisionID)
		scaleFixture(t, admin, config.Namespace, deployment, 2)
		waitForCandidatePods(t, admin, config.Namespace, candidate.RevisionID)
		shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
		receipt, err := executor.Apply(t.Context(), signedRevision(t, config, shift))
		if err != nil || receipt.Outcome != runtime.OutcomeObserved {
			t.Fatalf("signed SHIFT did not converge: %+v %v", receipt, err)
		}
		if calls < 3 || !read.used {
			t.Fatalf("SHIFT did not re-observe replacement and interleaved shards: probes=%d mixed=%t", calls, read.used)
		}
		waitForRollout(t, executor, candidate)
		t.Logf("Pod UID 교체와 분할 슬라이스 교차 읽기 뒤 탐침 %d회로 확정", calls)
	})
}

func candidateDeploymentName(t *testing.T, admin client.Interface, namespace string, revision work.ID) string {
	t.Helper()
	list, err := admin.AppsV1().Deployments(namespace).List(t.Context(), meta.ListOptions{LabelSelector: revisionLabel + "=" + revision.String()})
	check(t, err)
	if len(list.Items) != 1 {
		t.Fatalf("wanted a single Deployment for %s, got %d", revision, len(list.Items))
	}
	return list.Items[0].Name
}

func waitForSlices(t *testing.T, ctx context.Context, admin client.Interface, namespace, service string, match func([]discovery.EndpointSlice) bool) {
	t.Helper()
	check(t, wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 12*time.Second, true, func(ctx context.Context) (bool, error) {
		parts, err := admin.DiscoveryV1().EndpointSlices(namespace).List(ctx, meta.ListOptions{LabelSelector: discovery.LabelServiceName + "=" + service})
		return err == nil && match(parts.Items), err
	}))
}

func replaceSelectedPod(t *testing.T, ctx context.Context, admin client.Interface, namespace, service string) *discovery.EndpointSlice {
	t.Helper()
	var prior *discovery.EndpointSlice
	waitForSlices(t, ctx, admin, namespace, service, func(parts []discovery.EndpointSlice) bool {
		ready := readyShards(parts)
		if len(ready) == 2 {
			prior = ready[0].DeepCopy()
		}
		return prior != nil
	})
	ref := prior.Endpoints[0].TargetRef
	check(t, admin.CoreV1().Pods(namespace).Delete(ctx, ref.Name, meta.DeleteOptions{GracePeriodSeconds: new(int64(0)), Preconditions: &meta.Preconditions{UID: &ref.UID}}))
	waitForSlices(t, ctx, admin, namespace, service, func(parts []discovery.EndpointSlice) bool {
		ready := readyShards(parts)
		return len(ready) == 2 && !slices.ContainsFunc(ready, func(part discovery.EndpointSlice) bool {
			return part.Endpoints[0].TargetRef.UID == ref.UID
		})
	})
	return prior
}

func readyShards(parts []discovery.EndpointSlice) []discovery.EndpointSlice {
	var ready []discovery.EndpointSlice
	for _, part := range parts {
		if len(part.Endpoints) == 1 {
			e := part.Endpoints[0]
			if e.TargetRef != nil && e.Conditions.Ready != nil && *e.Conditions.Ready {
				ready = append(ready, part)
			}
		}
	}
	return ready
}

type interleavedSlice struct {
	next  http.RoundTripper
	stale *discovery.EndpointSlice
	used  bool
	keep  bool
}

func sliceReadConfig(limited *rest.Config, read *interleavedSlice) *rest.Config {
	config := rest.CopyConfig(limited)
	config.ContentType, config.AcceptContentTypes = "application/json", "application/json"
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		read.next = next
		return read
	})
	return config
}

func (r *interleavedSlice) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := r.next.RoundTrip(req)
	if err != nil || r.stale == nil || !strings.HasSuffix(req.URL.Path, "/endpointslices") || res.StatusCode != http.StatusOK {
		return res, err
	}
	var list discovery.EndpointSliceList
	err = json.NewDecoder(res.Body).Decode(&list)
	if err := errors.Join(err, res.Body.Close()); err != nil {
		return nil, err
	}
	index := slices.IndexFunc(list.Items, func(item discovery.EndpointSlice) bool { return item.Name == r.stale.Name })
	if index < 0 {
		list.Items = append(list.Items, *r.stale)
	} else {
		list.Items[index] = *r.stale
	}
	r.used = true
	if !r.keep {
		r.stale = nil
	}
	data, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	res.ContentLength = int64(len(data))
	res.Header.Del("Content-Length")
	return res, nil
}
