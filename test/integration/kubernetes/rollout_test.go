//go:build integration

package kubernetes_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	client "k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"

	adapter "github.com/codename-dev/codename/internal/adapters/kubernetes"
	nodeexec "github.com/codename-dev/codename/internal/agent/executor"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	planner "github.com/codename-dev/codename/internal/runtimeplan/kubernetes"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

const revisionLabel = "codename.example/revision"

func testCandidateRollout(t *testing.T, limited *rest.Config, admin, kube client.Interface, config adapter.Config, executor *adapter.Executor, initial runtime.ResolvedPlacement) {
	t.Helper()
	t.Run("CT-LC-03", func(t *testing.T) {
		beforeRoute := captureRoute(t, limited, kube, config, initial.Resource)
		before := readService(t, kube, config.Namespace, initial.Resource)
		next := nextPlacement(initial, work.ID{9})
		plan := stage(t, executor, config, next)
		staged := readService(t, kube, config.Namespace, initial.Resource)
		if !reflect.DeepEqual(before.Spec.Selector, staged.Spec.Selector) || before.UID != staged.UID {
			t.Fatal("staging changed the live Service")
		}

		waitForCandidatePods(t, admin, config.Namespace, next.RevisionID)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// Only a Gateway connector routes public traffic (D-029 supplement).
		routed := config.Profile == runtime.ProfileGateway
		var traffic <-chan trafficSample
		var samples []trafficSample
		if routed {
			traffic = sampleTraffic(ctx, config.Probe.(httpsProbe))
		}
		beforeInstances := selectedInstances(t, admin, config.Namespace, initial)
		if routed {
			samples = waitForTraffic(t, traffic, 20, time.Time{})
		}
		selectedAt := observeSelectorSwitch(t, admin, config.Namespace, before, next.RevisionID)
		shift := plan.Actions[1].(runtime.KubernetesRevision).Spec()
		wrong := shift
		wrong.ExpectedActiveRevisionID = work.ID{99}
		rejected, err := executor.Apply(t.Context(), signedRevision(t, config, wrong))
		if !errors.Is(err, errcode.AGENT003) || rejected.Outcome != runtime.OutcomeRejected {
			t.Fatalf("stale signed SHIFT: %+v %v", rejected, err)
		}
		if found := readService(t, kube, config.Namespace, initial.Resource); found.ResourceVersion != staged.ResourceVersion {
			t.Fatal("stale signed SHIFT changed the Service")
		}
		receipt, err := executor.Apply(t.Context(), signedRevision(t, config, shift))
		if err != nil || receipt.Outcome != runtime.OutcomeObserved {
			t.Fatalf("signed SHIFT: %+v %v", receipt, err)
		}
		waitForRollout(t, executor, next)
		if routed {
			samples = append(samples, waitForTraffic(t, traffic, 20, time.Now())...)
		}
		afterInstances := selectedInstances(t, admin, config.Namespace, next)
		selected := readService(t, kube, config.Namespace, initial.Resource)
		if selected.UID != before.UID || selected.Spec.Selector[revisionLabel] != next.RevisionID.String() ||
			!reflect.DeepEqual(selected.Spec.Ports, before.Spec.Ports) || selected.Annotations["fixture.example/keep"] != "yes" {
			t.Fatalf("unexpected stable Service after switch: %+v", selected)
		}
		oldSecret := createRevisionSecret(t, admin, config.Namespace, initial.RevisionID)
		assertRetirement(t, kube, config, executor, initial, next)
		cancel()
		if routed {
			for sample := range traffic {
				samples = append(samples, sample)
			}
			checkTransitionTraffic(t, samples, selectedAt, beforeInstances, afterInstances)
		}
		waitRevisionSecretDeleted(t, admin, config.Namespace, oldSecret)
		if routed {
			// Only a served route has a data plane probe that can refuse a SHIFT.
			assertSelectorRollback(t, limited, admin, kube, config, next)
		}
		testEndpointOwnershipFailures(t, limited, admin, kube, config, next)
		testEndpointReconciliation(t, executor, admin, config, next)
		testDelayedEndpointObservation(t, limited, config, next)
		testWrongSliceServiceOwner(t, limited, admin, config, next)
		testEmptySlicesDuringShift(t, limited, admin, config, next)
		testRecreatedPodsDuringShift(t, limited, admin, config, next)
		if after := captureRoute(t, limited, kube, config, initial.Resource); !reflect.DeepEqual(beforeRoute, after) {
			t.Fatalf("rollout changed route spec: before=%v after=%v", beforeRoute, after)
		}
	})
}

func waitForCandidatePods(t *testing.T, admin client.Interface, namespace string, revision work.ID) {
	t.Helper()
	deployments := admin.AppsV1().Deployments(namespace)
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 45*time.Second, true, func(ctx context.Context) (bool, error) {
		items, err := deployments.List(ctx, meta.ListOptions{LabelSelector: revisionLabel + "=" + revision.String()})
		if err != nil || len(items.Items) != 1 {
			return false, err
		}
		candidate := items.Items[0]
		return candidate.Spec.Replicas != nil && *candidate.Spec.Replicas > 0 &&
			candidate.Status.ObservedGeneration == candidate.Generation &&
			candidate.Status.AvailableReplicas == *candidate.Spec.Replicas, nil
	}))
}

func nextPlacement(in runtime.ResolvedPlacement, revision work.ID) runtime.ResolvedPlacement {
	in.Resource.Generation++
	in.Resource.Fence++
	in.RevisionID = revision
	if len(in.Kubernetes.Environment) != 0 {
		settings := *in.Kubernetes
		settings.Environment = []runtime.KubernetesEnvironment{{Key: referenceMarkerKey, Value: fmt.Sprintf("rollout-%d", in.Resource.Generation)}}
		in.Kubernetes = &settings
	}
	return in
}

func stage(t *testing.T, executor *adapter.Executor, config adapter.Config, placement runtime.ResolvedPlacement) runtime.RuntimePlan {
	t.Helper()
	observation, err := executor.Observe(t.Context(), config.Target, placement.Resource)
	check(t, err)
	plan, err := (planner.Planner{}).Plan(placement, observation)
	check(t, err)
	prepare := plan.Actions[0].(runtime.KubernetesRevision).Spec()
	receipt, err := executor.Apply(t.Context(), signedRevision(t, config, prepare))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("signed PREPARE: %+v %v", receipt, err)
	}
	return plan
}

func applyAction(t *testing.T, executor *adapter.Executor, config adapter.Config, action work.TypedAction) {
	t.Helper()
	receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, action))
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("apply %v: %+v %v (cause: %v)", action.Kind(), receipt, err, errors.Unwrap(err))
	}
}

func readService(t *testing.T, kube client.Interface, namespace string, ref runtime.ResourceRef) *core.Service {
	t.Helper()
	service, err := kube.CoreV1().Services(namespace).Get(t.Context(), objectName(ref), meta.GetOptions{})
	check(t, err)
	return service
}

func captureRoute(t *testing.T, limited *rest.Config, kube client.Interface, config adapter.Config, ref runtime.ResourceRef) any {
	t.Helper()
	if config.Profile == runtime.ProfileIngress {
		// An ingress connector issues no route.
		_, err := kube.NetworkingV1().Ingresses(config.Namespace).Get(t.Context(), objectName(ref), meta.GetOptions{})
		if !apierrors.IsNotFound(err) {
			t.Fatalf("ingress connector wrote an Ingress: %v", err)
		}
		return nil
	}
	gateway, err := gatewayclient.NewForConfig(limited)
	check(t, err)
	name := objectName(routeResource(runtime.ResolvedPlacement{Resource: ref}))
	route, err := gateway.GatewayV1().HTTPRoutes(config.Namespace).Get(t.Context(), name, meta.GetOptions{})
	check(t, err)
	return route.Spec
}

func assertRetirement(t *testing.T, kube client.Interface, config adapter.Config, executor *adapter.Executor, previous, next runtime.ResolvedPlacement) {
	t.Helper()
	retire, err := runtime.NewKubernetesRetirement(runtime.KubernetesRetirementSpec{Ref: next.Resource, RevisionID: previous.RevisionID, DrainTimeout: 8 * time.Second})
	check(t, err)
	input := envelope(t, config.Target, retire)
	receipt, err := executor.Apply(t.Context(), input)
	if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected || countRevision(t, kube, config.Namespace, previous.RevisionID) != 1 {
		t.Fatalf("deployment retired before drain: %+v %v", receipt, err)
	}
	check(t, wait.PollUntilContextTimeout(t.Context(), 500*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		receipt, err := executor.Apply(ctx, input)
		if errors.Is(err, errcode.RUN002) {
			return false, nil
		}
		return receipt.Outcome == runtime.OutcomeObserved, err
	}))
	waitDeleted(t, kube, config.Namespace, previous.RevisionID)
	applyAction(t, executor, config, retire)
}

func assertSelectorRollback(t *testing.T, limited *rest.Config, admin, kube client.Interface, config adapter.Config, current runtime.ResolvedPlacement) {
	t.Helper()
	failure := nextPlacement(current, work.ID{10})
	settings := *failure.Kubernetes
	appPort := settings.Port
	settings.Port = 0
	settings.Ports = []runtime.KubernetesPort{{Name: "http", Port: appPort}, {Name: "metrics", Port: 9090}}
	failure.Kubernetes = &settings
	before := readService(t, kube, config.Namespace, current.Resource)
	config.Probe = rejectRevisionProbe{DataPlaneProbe: config.Probe, rejected: failure.RevisionID}
	config.RolloutTimeout = 20 * time.Second
	executor, err := adapter.New(limited, config)
	check(t, err)
	plan := stage(t, executor, config, failure)
	failedSecret := createRevisionSecret(t, admin, config.Namespace, failure.RevisionID)
	receipt, err := executor.Apply(t.Context(), envelope(t, config.Target, plan.Actions[1]))
	if !errors.Is(err, errcode.RUN002) || receipt.Outcome != runtime.OutcomeRejected {
		t.Fatalf("expected verified rollback: %+v %v (cause: %v)", receipt, err, errors.Unwrap(err))
	}
	after := readService(t, kube, config.Namespace, current.Resource)
	if after.UID != before.UID || !reflect.DeepEqual(before.Spec.Selector, after.Spec.Selector) ||
		!reflect.DeepEqual(before.Spec.Ports, after.Spec.Ports) {
		t.Fatalf("selector and ports not restored: %+v", after.Spec)
	}
	waitDeleted(t, kube, config.Namespace, failure.RevisionID)
	waitRevisionSecretDeleted(t, admin, config.Namespace, failedSecret)
	waitForRollout(t, executor, current)
}

func createRevisionSecret(t *testing.T, admin client.Interface, namespace string, revision work.ID) string {
	t.Helper()
	deployments, err := admin.AppsV1().Deployments(namespace).List(t.Context(), meta.ListOptions{
		LabelSelector: revisionLabel + "=" + revision.String(),
	})
	check(t, err)
	if len(deployments.Items) != 1 {
		t.Fatalf("expected one revision owner: %d", len(deployments.Items))
	}
	owner := deployments.Items[0]
	name := owner.Name + "-fixture"
	_, err = admin.CoreV1().Secrets(namespace).Create(t.Context(), &core.Secret{
		ObjectMeta: meta.ObjectMeta{Name: name, OwnerReferences: []meta.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment", Name: owner.Name, UID: owner.UID,
		}}},
		Type: core.SecretTypeOpaque,
	}, meta.CreateOptions{})
	check(t, err)
	return name
}

func waitRevisionSecretDeleted(t *testing.T, admin client.Interface, namespace, name string) {
	t.Helper()
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := admin.CoreV1().Secrets(namespace).Get(ctx, name, meta.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}))
}

func countRevision(t *testing.T, kube client.Interface, namespace string, revision work.ID) int {
	t.Helper()
	items, err := kube.AppsV1().Deployments(namespace).List(t.Context(), meta.ListOptions{LabelSelector: revisionLabel + "=" + revision.String()})
	check(t, err)
	return len(items.Items)
}

func waitDeleted(t *testing.T, kube client.Interface, namespace string, revision work.ID) {
	t.Helper()
	check(t, wait.PollUntilContextTimeout(t.Context(), 200*time.Millisecond, 10*time.Second, true, func(context.Context) (bool, error) {
		return countRevision(t, kube, namespace, revision) == 0, nil
	}))
}

type rejectRevisionProbe struct {
	runtime.DataPlaneProbe
	rejected work.ID
}

func (p rejectRevisionProbe) ProbePublic(ctx context.Context, host runtime.ApprovedHostname, expected runtime.ExpectedService) (runtime.PublicProbe, error) {
	if expected.Revision == p.rejected {
		return runtime.PublicProbe{}, nil
	}
	return p.DataPlaneProbe.ProbePublic(ctx, host, expected)
}

type trafficSample struct {
	started, completed  time.Time
	reply               fixtureIdentity
	forwardInterruption error
	err                 error
}

func sampleTraffic(ctx context.Context, probe httpsProbe) <-chan trafficSample {
	results := make(chan trafficSample, 1024)
	go func() {
		defer close(results)
		ticker := time.NewTicker(time.Second / 20)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				sample := sampleRequest(context.WithoutCancel(ctx), probe)
				results <- sample
				if sample.forwardInterruption != nil && sample.err != nil {
					return
				}
			}
		}
	}()
	return results
}

func sampleRequest(ctx context.Context, probe httpsProbe) (sample trafficSample) {
	sample.started = time.Now()
	defer func() { sample.completed = time.Now() }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.endpoint, nil)
	if err != nil {
		sample.err = err
		return sample
	}
	req.Host = hostname
	response, interruption, err := probe.do(req)
	sample.forwardInterruption = interruption
	if err != nil {
		sample.err = err
		return sample
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	if response.StatusCode != http.StatusOK {
		err = errors.Join(err, errors.New(response.Status))
	}
	sample.reply = responseIdentity(response, body)
	sample.err = errors.Join(err, response.Body.Close())
	return sample
}

func waitForTraffic(t *testing.T, traffic <-chan trafficSample, count int, since time.Time) []trafficSample {
	t.Helper()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	var samples []trafficSample
	for count > 0 {
		select {
		case sample, ok := <-traffic:
			if !ok {
				t.Fatal("traffic sampler stopped before collecting enough responses")
			}
			if sample.err != nil {
				check(t, errors.Join(sample.err, sample.forwardInterruption))
			}
			samples = append(samples, sample)
			if !sample.started.Before(since) {
				count--
			}
		case <-timeout.C:
			t.Fatal("traffic sampler did not collect enough successful responses")
		}
	}
	return samples
}

func signedRevision(t *testing.T, config adapter.Config, spec runtime.KubernetesRevisionSpec) runtime.VerifiedEnvelope {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	check(t, err)
	binder := nodeexec.KubernetesRevisionBinder{
		Target: config.Target, Installation: config.Installation, Namespace: config.Namespace,
		Verify: func(_ context.Context, keyID string, message, signature []byte) error {
			if keyID != "fixture" || !ed25519.Verify(public, message, signature) {
				return workcodec.ErrWorkDenied
			}
			return nil
		},
	}
	action, err := runtime.NewKubernetesRevision(spec)
	check(t, err)
	input, err := agentwire.KubernetesRevisionInput(action, config.Namespace)
	check(t, err)
	envelope := &workcodec.SignedEnvelope{
		InstallationId: config.Installation.String(), OrgId: work.ID{6}.String(),
		AgentId: config.Target.AgentID.String(), TargetId: config.Target.TargetID.String(),
		TargetKind: workcodec.ClusterTarget, Role: workcodec.ClusterConnector,
		OperationId: work.ID{7}.String(), ResourceId: spec.Ref.ID.String(), ResourceGeneration: uint64(spec.Ref.Generation),
		ResourceFence: uint64(spec.Ref.Fence), SigningFormat: 1, KeyId: "fixture",
		Scope: agentv1.WorkScope_WORK_SCOPE_ORGANIZATION, Action: agentv1.Action_ACTION_ENSURE_REVISION,
		Input: input,
	}
	inputDigest, err := workcodec.InputDigest(envelope.Input)
	check(t, err)
	envelope.InputDigest = inputDigest[:]
	digest, err := workcodec.WorkDigest(envelope)
	check(t, err)
	envelope.WorkDigest = digest[:]
	message, err := workcodec.SigningInput(envelope)
	check(t, err)
	envelope.Signature = ed25519.Sign(private, message)

	invalid := workcodec.Clone(envelope)
	invalid.Signature[0] ^= 1
	if _, err := binder.Bind(t.Context(), invalid); !errors.Is(err, workcodec.ErrWorkDenied) {
		t.Fatal("mutated signature passed revision binding")
	}
	bound, err := binder.Bind(t.Context(), envelope)
	check(t, err)
	return bound
}
