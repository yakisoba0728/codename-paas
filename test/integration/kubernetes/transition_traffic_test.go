//go:build integration

package kubernetes_test

import (
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	client "k8s.io/client-go/kubernetes"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const referenceMarkerKey = "FIXTURE_MARKER"

type fixtureIdentity struct {
	build, marker, instance string
}

type fixtureDeployment struct {
	revision work.ID
	digest   work.Digest
	build    string
	marker   string
}

func configureReferenceFixture(t *testing.T, placement *runtime.ResolvedPlacement) {
	t.Helper()
	arguments := strings.Fields(os.Getenv("R3B_RUNTIME_FIXTURE"))
	if len(arguments) == 0 {
		return
	}
	if len(arguments) != 3 || !strings.HasPrefix(arguments[2], "sha256:") {
		t.Fatal("reference fixture requires a pinned build, repository and digest")
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(arguments[2], "sha256:"))
	check(t, err)
	if len(raw) != len(work.Digest{}) {
		t.Fatal("reference fixture digest has the wrong size")
	}
	placement.ImageDigest = work.Digest(raw)
	placement.Kubernetes.Repository = arguments[1]
	placement.Kubernetes.Port = 8080
	placement.Kubernetes.Environment = []runtime.KubernetesEnvironment{{Key: referenceMarkerKey, Value: "initial"}}
}

func responseIdentity(response *http.Response, body []byte) fixtureIdentity {
	field := func(name string) string {
		if values := response.Header.Values(name); len(values) == 1 {
			return values[0]
		}
		return ""
	}
	id := fixtureIdentity{
		build: field("X-Codename-Fixture-Build"), marker: field("X-Codename-Fixture-Marker"),
		instance: field("X-Codename-Fixture-Instance"),
	}
	if id == (fixtureIdentity{}) {
		for line := range strings.SplitSeq(string(body), "\n") {
			if instance, found := strings.CutPrefix(strings.TrimSpace(line), "Hostname: "); found {
				id.instance = instance
				break
			}
		}
	}
	return id
}

func selectedInstances(t *testing.T, kube client.Interface, namespace string, placement runtime.ResolvedPlacement) map[string]fixtureDeployment {
	t.Helper()
	record := fixtureDeployment{revision: placement.RevisionID, digest: placement.ImageDigest}
	if config := strings.Fields(os.Getenv("R3B_RUNTIME_FIXTURE")); len(config) == 3 {
		record.build = config[0]
		record.marker = placement.Kubernetes.Environment[0].Value
	}
	service := readService(t, kube, namespace, placement.Resource)
	collection := kube.DiscoveryV1().EndpointSlices(namespace)
	slices, err := collection.List(t.Context(), meta.ListOptions{LabelSelector: discovery.LabelServiceName + "=" + service.Name})
	check(t, err)
	instances := make(map[string]fixtureDeployment)
	for _, part := range slices.Items {
		if part.Labels[discovery.LabelManagedBy] != "endpointslice-controller.k8s.io" || !meta.IsControlledBy(&part, service) {
			t.Fatalf("unexpected EndpointSlice owner: %s", part.Name)
		}
		for _, endpoint := range part.Endpoints {
			if endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready {
				continue
			}
			ref := endpoint.TargetRef
			if ref == nil || ref.Kind != "Pod" {
				t.Fatalf("unexpected ready target: %+v", ref)
			}
			pod, err := kube.CoreV1().Pods(namespace).Get(t.Context(), ref.Name, meta.GetOptions{})
			check(t, err)
			if pod.UID != ref.UID || pod.Labels[revisionLabel] != record.revision.String() || len(pod.Spec.Containers) != 1 ||
				pod.Spec.Containers[0].Image != placement.Kubernetes.Repository+"@sha256:"+record.digest.String() {
				t.Fatalf("ready endpoint %s does not match the fixture deployment", ref.Name)
			}
			instances[pod.Name] = record
		}
	}
	if len(instances) != int(placement.Kubernetes.Replicas) {
		t.Fatalf("expected %d ready fixture instances, got %d", placement.Kubernetes.Replicas, len(instances))
	}
	return instances
}

func observeSelectorSwitch(t *testing.T, kube client.Interface, namespace string, service *core.Service, next work.ID) <-chan time.Time {
	t.Helper()
	stream, err := kube.CoreV1().Services(namespace).Watch(t.Context(), meta.ListOptions{
		FieldSelector: "metadata.name=" + service.Name, ResourceVersion: service.ResourceVersion,
	})
	check(t, err)
	t.Cleanup(stream.Stop)
	when := make(chan time.Time, 1)
	go func() {
		defer close(when)
		for event := range stream.ResultChan() {
			svc, ok := event.Object.(*core.Service)
			if ok && svc.UID == service.UID && svc.Spec.Selector[revisionLabel] == next.String() {
				when <- time.Now()
				return
			}
		}
	}()
	return when
}

func waitSelectorSwitch(t *testing.T, switched <-chan time.Time) time.Time {
	t.Helper()
	var selected time.Time
	select {
	case selected = <-switched:
	case <-time.After(3 * time.Second):
		t.Fatal("no stable Service selector update was observed")
	}
	if selected.IsZero() {
		t.Fatal("the Service watch ended before the candidate was selected")
	}
	return selected
}

func checkTransitionTraffic(t *testing.T, samples []trafficSample, switched <-chan time.Time, prior, next map[string]fixtureDeployment) {
	t.Helper()
	selected := waitSelectorSwitch(t, switched)
	var lastPrior, firstNext time.Time
	interruptions := 0
	for _, sample := range samples {
		if sample.err != nil {
			check(t, errors.Join(sample.err, sample.forwardInterruption))
		}
		if sample.forwardInterruption != nil {
			interruptions++
			t.Logf("하네스 오류로 같은 요청을 재전송: %v", sample.forwardInterruption)
		}
		id := sample.reply
		record, previous := prior[id.instance]
		exists := previous
		if !previous {
			record, exists = next[id.instance]
		}
		if !exists || id.build != record.build || id.marker != record.marker {
			t.Fatalf("unexpected fixture response %+v", id)
		}
		if previous {
			lastPrior = sample.completed
		} else if firstNext.IsZero() {
			firstNext = sample.completed
		}
	}
	if lastPrior.IsZero() || firstNext.IsZero() || lastPrior.Sub(selected) >= 8*time.Second {
		t.Fatalf("incomplete or late data-plane switch: selected=%s old=%s new=%s", selected, lastPrior, firstNext)
	}
	t.Logf("20 RPS 전환 시험: 응답 %d건, 제품 오류 0건, 하네스 통로 오류 %d건, 선택자 갱신 뒤 이전 인스턴스의 마지막 응답 %s, 새 인스턴스의 첫 응답 %s",
		len(samples), interruptions, max(0, lastPrior.Sub(selected)).Round(time.Millisecond), max(0, firstNext.Sub(selected)).Round(time.Millisecond))
}
