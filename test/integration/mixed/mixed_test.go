//go:build integration

package mixed

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/docker"
	"github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	kubeclient "k8s.io/client-go/kubernetes"
)

const (
	hostname    = "route.r3b.test"
	repository  = "docker.io/traefik/whoami"
	imageHash   = "200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
	revisionKey = "codename.example/revision"
)

var (
	install   = work.ID{64}
	dockerApp = work.ID{33}
	dockerEnv = work.ID{35}
)

type mixedFixture struct {
	ctx              context.Context
	kube             kubeclient.Interface
	k                *kubernetes.Executor
	d                *docker.Executor
	lab              testkit.DinDNode
	probe            *publicProbe
	kTarget, dTarget releases.Target
	namespace        string
	proxyMu          sync.RWMutex
	address          string
	probeConnected   bool
	phaseTimes       []time.Duration
}

func TestRealMixedRelease(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	namespace := os.Getenv("R3B_NAMESPACE")
	if namespace == "" || os.Getenv("CODENAME_TEST_DIND") != "1" {
		t.Skip("use CODENAME_TEST_DIND=1 CODENAME_TEST_MIXED=1 test/integration/kubernetes/run.sh host")
	}
	f := prepareMixed(t, namespace)
	raw, err := hex.DecodeString(imageHash)
	require(t, err)
	stable := releases.Revision{ID: work.ID{81}, Digest: work.Digest(raw)}
	candidate := releases.Revision{ID: work.ID{82}, Digest: stable.Digest}
	var state releases.State
	baseline := processRSS(t)
	f.run(t, &state, stable, 1, false)
	before, err := f.service(t)
	require(t, err)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	done, count, faults := f.sample(ctx)
	f.probe.rejected.Store(82)
	f.run(t, &state, candidate, 2, false)
	if !state.Mixed() || state.Run.Status != releases.PartiallyApplied {
		t.Fatalf("expected mixed serving revisions after Kubernetes rollback: %+v", state.Run.Progress)
	}
	after, err := f.service(t)
	require(t, err)
	if before != after {
		t.Fatal("Kubernetes service identity or restored selector changed")
	}
	f.run(t, &state, stable, 3, true)
	cancel()
	<-done
	if state.Mixed() || state.Run.Status != releases.Successful || count.Load() < 20 || faults.Load() != 0 {
		t.Fatalf("mixed recovery and traffic: status=%v requests=%d errors=%d", state.Run.Status, count.Load(), faults.Load())
	}
	logScaleSample(t, "dind+k3s", 2, baseline, processRSS(t), f.phaseTimes)
	t.Logf("DinD+k3s: common revision, partial failure, stable Service selector restoration and rollback. 20 RPS, %d requests, %d errors", count.Load(), faults.Load())
}

func prepareMixed(t *testing.T, namespace string) *mixedFixture {
	t.Helper()
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r4d-", UnixSocket: true})
	lab := labs[0]
	require(t, lab.LoadPinnedImage(ctx, repository+"@sha256:"+imageHash))
	engine, err := lab.NewClient()
	require(t, err)
	t.Cleanup(func() { require(t, engine.Close()) })
	config, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	require(t, err)
	ns, err := admin.CoreV1().Namespaces().Get(ctx, namespace, meta.GetOptions{})
	require(t, err)
	if ns.Labels["codename.example/test-run"] != namespace {
		t.Fatal("mixed release fixture requires an owned disposable namespace")
	}
	limited, err := testkit.K3sServiceAccount(ctx, admin, config, namespace, os.Getenv("R3B_CONNECTOR"))
	require(t, err)
	dTarget := releases.Target{Ref: work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{71}, AgentID: work.ID{72}}, ResourceID: work.ID{73}, HostID: work.ID{74}}
	kTarget := releases.Target{Ref: work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{75}, AgentID: work.ID{76}}, ResourceID: work.ID{77}}
	d, err := docker.New(engine, install, dTarget.Ref)
	require(t, err)
	probe := newPublicProbe(t, admin, namespace)
	k, err := kubernetes.New(limited, kubernetes.Config{
		Target: kTarget.Ref, Installation: install, Namespace: namespace, Profile: runtime.ProfileGateway,
		Class: namespace, Controller: "traefik.io/gateway-controller", GatewayName: "r3b-gateway", GatewayListener: "websecure", Listener: "websecure",
		TLSSecret: "r3b-tls", GatewayNamespace: os.Getenv("R3B_GATEWAY_NAMESPACE"), Probe: probe, RolloutTimeout: 12 * time.Second,
		Evidence: func(context.Context, runtime.TargetRef) kubernetes.Evidence {
			return kubernetes.Evidence{ExpiresAt: time.Now().Add(time.Minute), NetworkPolicyEnforced: os.Getenv("R3B_CNI_VERIFIED") == "1",
				SecretsEncrypted: true, RestrictedRBAC: true, CertificateReady: true, IngressControllerReady: true}
		},
	})
	require(t, err)
	return &mixedFixture{ctx: ctx, kube: admin, k: k, d: d, lab: lab, probe: probe, kTarget: kTarget, dTarget: dTarget, namespace: namespace}
}

func (f *mixedFixture) run(t *testing.T, state *releases.State, revision releases.Revision, number byte, rollback bool) {
	t.Helper()
	plan := releases.Plan{OperationID: work.ID{number}, Generation: work.Generation(number), Fence: work.ResourceFence(number), Rollback: rollback,
		Deployments: []releases.Deployment{{PlacementID: work.ID{91}, Revision: revision, Targets: []releases.Target{f.dTarget}},
			{PlacementID: work.ID{92}, Revision: revision, Targets: []releases.Target{f.kTarget}}}}
	require(t, state.Start(plan))
	for {
		started := time.Now()
		command, available, err := state.Next(plan.OperationID)
		require(t, err)
		if !available {
			return
		}
		effect := releases.Succeeded
		if command.Token.Target.Kind == work.RuntimeDocker {
			f.dockerPhase(t, command)
		} else {
			effect = f.kubernetesPhase(t, command)
		}
		require(t, state.Record(releases.Result{Token: command.Token, Effect: effect, ObservedAt: time.Now()}))
		f.phaseTimes = append(f.phaseTimes, time.Since(started))
	}
}

func (f *mixedFixture) dockerPhase(t *testing.T, c releases.Command) {
	t.Helper()
	switch c.Token.Phase {
	case releases.Prepare:
		f.applyDocker(t, c, c.Desired, runtime.DockerEnsure)
		if !f.probeConnected {
			network := "cn-net-" + dockerEnv.String() + "-" + dockerApp.String()
			_, err := f.lab.Docker(f.ctx, "container", "run", "-d", "--network", network, "--name", "cn-r4d-probe", f.lab.ImageID, "sleep", "600")
			require(t, err)
			f.probeConnected = true
		}
	case releases.Verify, releases.Shift:
		observation, err := f.d.Observe(f.ctx, c.Token.Target, c.Token.Resource)
		require(t, err)
		for _, replica := range observation.Docker {
			if replica.Running && replica.RevisionID == c.Desired.ID {
				address := net.JoinHostPort(replica.Address, "80")
				var probeErr error
				if err := wait.PollUntilContextTimeout(f.ctx, 50*time.Millisecond, 5*time.Second, true, func(ctx context.Context) (bool, error) {
					probeErr = f.dockerHTTP(ctx, address)
					return probeErr == nil, nil
				}); err != nil {
					t.Fatalf("Docker phase %v at %s: %v (last probe: %v)", c.Token.Phase, address, err, probeErr)
				}
				if c.Token.Phase == releases.Shift {
					f.proxyMu.Lock()
					f.address = address
					f.proxyMu.Unlock()
				}
				return
			}
		}
		t.Fatal("Docker candidate is absent")
	case releases.Drain:
		if c.Retiring.ID != (work.ID{}) {
			f.applyDocker(t, c, c.Retiring, runtime.DockerRetire)
		}
	}
}

func (f *mixedFixture) applyDocker(t *testing.T, c releases.Command, revision releases.Revision, action runtime.DockerOperation) {
	t.Helper()
	step, err := runtime.NewDockerAction(runtime.ResolvedPlacement{Target: c.Token.Target, Resource: c.Token.Resource, ApplicationID: dockerApp,
		RevisionID: revision.ID, ImageDigest: revision.Digest, Docker: &runtime.DockerPlacement{
			InstallationID: install, OrganizationID: work.ID{34}, EnvironmentID: dockerEnv, Operation: action, Repository: repository, Port: 80, Replicas: 1,
		}})
	require(t, err)
	envelope := bind(t, c, step)
	receipt, err := f.d.Apply(f.ctx, envelope)
	require(t, err)
	if receipt.Outcome != runtime.OutcomeObserved || receipt.Resource != c.Token.Resource {
		t.Fatalf("Docker receipt = %+v", receipt)
	}
}

func (f *mixedFixture) kubernetesPhase(t *testing.T, c releases.Command) releases.Effect {
	t.Helper()
	var effect work.TypedAction
	var err error
	revision := runtime.KubernetesRevisionSpec{Ref: c.Token.Resource, RevisionID: c.Desired.ID, Repository: repository, Digest: c.Desired.Digest, Port: 80, Replicas: 1}
	switch c.Token.Phase {
	case releases.Prepare:
		revision.Stage = runtime.KubernetesPrepare
		effect, err = runtime.NewKubernetesRevision(revision)
	case releases.Verify:
		if err := wait.PollUntilContextTimeout(f.ctx, 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
			rows, err := f.kube.AppsV1().Deployments(f.namespace).List(ctx, meta.ListOptions{LabelSelector: revisionKey + "=" + c.Desired.ID.String()})
			return err == nil && len(rows.Items) == 1 && rows.Items[0].Status.AvailableReplicas == 1, err
		}); err != nil {
			t.Fatalf("Kubernetes candidate %v did not become available: %v", c.Desired.ID, err)
		}
	case releases.Shift:
		revision.Stage = runtime.KubernetesShift
		revision.ExpectedActiveRevisionID = c.Previous.ID
		effect, err = runtime.NewKubernetesRevision(revision)
	case releases.VerifyServing:
		var observation runtime.Observation
		var probeErr error
		if err := wait.PollUntilContextTimeout(f.ctx, 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
			observation, probeErr = f.k.Observe(ctx, c.Token.Target, c.Token.Resource)
			return probeErr == nil && observation.Ready && observation.RevisionID == c.Desired.ID, nil
		}); err != nil {
			t.Fatalf("Kubernetes revision %v did not serve: %v (last observation: %+v, error: %v)", c.Desired.ID, err, observation, probeErr)
		}
	case releases.Retire:
		if c.Retiring.ID != (work.ID{}) {
			effect, err = runtime.NewKubernetesRetirement(runtime.KubernetesRetirementSpec{Ref: c.Token.Resource, RevisionID: c.Retiring.ID})
		}
	}
	require(t, err)
	if effect == nil {
		return releases.Succeeded
	}
	receipt, err := f.k.Apply(f.ctx, bind(t, c, effect))
	if receipt.Outcome == runtime.OutcomeRejected && c.Token.Phase == releases.Shift && c.Desired.ID[0] == byte(f.probe.rejected.Load()) {
		return releases.Failed
	}
	if err != nil || receipt.Outcome != runtime.OutcomeObserved {
		t.Fatalf("Kubernetes phase %v, revision %v: receipt %+v, error %v", c.Token.Phase, c.Desired.ID, receipt, err)
	}
	if c.Token.Phase == releases.Shift && c.Previous.ID == (work.ID{}) {
		// The route is its own resource on the connector's approved listener
		// (D-029 supplement); the stable Service backs it by port name.
		routeID := c.Token.Resource.ID
		routeID[15] ^= 0x52
		route, err := runtime.NewKubernetesRoute(runtime.KubernetesRouteSpec{
			Ref: work.ResourceRef{ID: routeID, Generation: 1, Fence: 1}, Placement: c.Token.Resource.ID, PortName: "http",
			Hostname: hostname, Namespace: f.namespace, Parent: f.k.GatewayParent(),
		})
		require(t, err)
		receipt, err := f.k.Apply(f.ctx, bind(t, c, route))
		if err != nil || receipt.Outcome != runtime.OutcomeObserved {
			t.Fatalf("initial Kubernetes route: receipt %+v, error %v", receipt, err)
		}
	}
	return releases.Succeeded
}

func bind(t *testing.T, c releases.Command, action work.TypedAction) runtime.VerifiedEnvelope {
	t.Helper()
	envelope, err := runtime.BindVerifiedEnvelope(work.WorkKey{InstallationID: install, OrganizationID: work.ID{34}, OperationID: c.Token.OperationID,
		TargetID: c.Token.Target.TargetID, Step: c.Token.Sequence}, c.Token.Target, action, c.Desired.Digest)
	require(t, err)
	return envelope
}

func (f *mixedFixture) service(t *testing.T) ([2]string, error) {
	t.Helper()
	items, err := f.kube.CoreV1().Services(f.namespace).List(f.ctx, meta.ListOptions{LabelSelector: "codename.example/resource=" + f.kTarget.ResourceID.String()})
	if err != nil {
		return [2]string{}, err
	}
	if len(items.Items) != 1 {
		return [2]string{}, fmt.Errorf("expected one stable service, got %d", len(items.Items))
	}
	return [2]string{string(items.Items[0].UID), items.Items[0].Spec.Selector[revisionKey]}, nil
}

func (f *mixedFixture) dockerHTTP(ctx context.Context, address string) error {
	_, err := f.lab.Docker(ctx, "container", "exec", "cn-r4d-probe", "wget", "-qO-", "-T", "2", "http://"+address+"/")
	return err
}

func (f *mixedFixture) sample(ctx context.Context) (<-chan struct{}, *atomic.Int64, *atomic.Int64) {
	done := make(chan struct{})
	count, faults := new(atomic.Int64), new(atomic.Int64)
	go func() {
		defer close(done)
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		var samples sync.WaitGroup
		for {
			select {
			case <-ctx.Done():
				samples.Wait()
				return
			case <-tick.C:
				i := count.Add(1)
				samples.Go(func() {
					probe, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
					defer cancel()
					var err error
					if i%2 == 0 {
						f.proxyMu.RLock()
						err = f.dockerHTTP(probe, f.address)
						f.proxyMu.RUnlock()
					} else {
						_, _, err = f.probe.request(probe)
					}
					if err != nil {
						faults.Add(1)
					}
				})
			}
		}
	}()
	return done, count, faults
}

type publicProbe struct {
	client              *http.Client
	kube                kubeclient.Interface
	namespace, endpoint string
	rejected            atomic.Uint32
}

func newPublicProbe(t *testing.T, kube kubeclient.Interface, namespace string) *publicProbe {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(os.Getenv("R3B_CA"))) {
		t.Fatal("fixture CA is missing")
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: hostname, RootCAs: roots}}
	t.Cleanup(transport.CloseIdleConnections)
	return &publicProbe{client: &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, kube: kube, namespace: namespace,
		endpoint: "https://127.0.0.1:" + os.Getenv("R3B_PORT") + "/"}
}

func (p *publicProbe) request(ctx context.Context) (string, int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint, nil)
	if err != nil {
		return "", 0, err
	}
	request.Host = hostname
	response, err := p.client.Do(request)
	if err != nil {
		return "", 0, err
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8192))
	err = errors.Join(err, response.Body.Close())
	if response.StatusCode != 200 {
		err = errors.Join(err, fmt.Errorf("HTTP %d", response.StatusCode))
	}
	return string(body), response.StatusCode, err
}

func (*publicProbe) ProbePrivate(context.Context, runtime.ApprovedEndpoint) (runtime.Connectivity, error) {
	return runtime.Connectivity{}, errors.New("private probe is unused")
}

func (p *publicProbe) ProbePublic(ctx context.Context, _ runtime.ApprovedHostname, expected runtime.ExpectedService) (runtime.PublicProbe, error) {
	body, status, err := p.request(ctx)
	if err != nil {
		return runtime.PublicProbe{}, err
	}
	result := runtime.PublicProbe{Connectivity: runtime.Connectivity{CheckedAt: time.Now()}, TLSValid: true, StatusCode: status}
	for line := range strings.SplitSeq(body, "\n") {
		name, found := strings.CutPrefix(strings.TrimSpace(line), "Hostname: ")
		if !found {
			continue
		}
		pod, err := p.kube.CoreV1().Pods(p.namespace).Get(ctx, name, meta.GetOptions{})
		if err != nil {
			return result, err
		}
		if byte(p.rejected.Load()) != expected.Revision[0] && pod.Annotations[revisionKey] == expected.Revision.String() {
			result.Revision = expected.Revision
			result.Connectivity.Reachable = true
		}
		break
	}
	return result, nil
}

func require(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
