package kubernetes

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const networkProbeImage = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

// probeScenario says which probe Pods become ready and what happens to the
// server once the client starts.
type probeScenario struct {
	server, client bool
	keepPods       bool
	afterClient    func(c *probeCluster, server *core.Pod)
}

// probeCluster runs one Pod for every probe Deployment.
type probeCluster struct {
	client   *fake.Clientset
	scenario probeScenario
	mu       sync.Mutex
	created  []*apps.Deployment
}

func newProbeCluster(t *testing.T, scenario probeScenario, existing ...kuberuntime.Object) (*probeCluster, *Executor) {
	t.Helper()
	c := &probeCluster{client: fake.NewClientset(existing...), scenario: scenario}
	c.client.PrependReactor("create", "deployments", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		deployment := action.(k8stesting.CreateAction).GetObject().(*apps.Deployment).DeepCopy()
		c.mu.Lock()
		c.created = append(c.created, deployment)
		c.mu.Unlock()
		role := deployment.Spec.Template.Labels[networkProbeRole]
		pod := c.pod(deployment, "fd00::7", role == "server" && scenario.server || role == "client" && scenario.client)
		if role == "client" {
			pod.Status.PodIP = "10.42.0.8"
			if scenario.afterClient != nil {
				server, err := c.client.Tracker().Get(core.SchemeGroupVersion.WithResource("pods"), deployment.Namespace, "codename-network-probe-server-pod")
				if err != nil {
					return true, nil, err
				}
				scenario.afterClient(c, server.(*core.Pod))
			}
		}
		return false, nil, c.client.Tracker().Add(pod)
	})
	c.client.PrependReactor("delete", "deployments", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
		return false, nil, c.deleteDeploymentPods(action.(k8stesting.DeleteAction))
	})
	config := fixtureConfig(runtime.ProfileGateway)
	config.NetworkProbeImage = networkProbeImage
	config.WorkloadServiceAccount = "codename-workload"
	return c, &Executor{config: config, kube: c.client}
}

func (c *probeCluster) deleteDeploymentPods(action k8stesting.DeleteAction) error {
	if c.scenario.keepPods {
		return nil
	}
	pods := core.SchemeGroupVersion.WithResource("pods")
	list, err := c.client.Tracker().List(pods, core.SchemeGroupVersion.WithKind("Pod"), action.GetNamespace())
	if err != nil {
		return err
	}
	for _, pod := range list.(*core.PodList).Items {
		if strings.HasPrefix(pod.Name, action.GetName()+"-pod") {
			if err := c.client.Tracker().Delete(pods, pod.Namespace, pod.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *probeCluster) pod(deployment *apps.Deployment, address string, ready bool) *core.Pod {
	template := deployment.Spec.Template
	pod := &core.Pod{
		ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-pod", Namespace: deployment.Namespace,
			UID: types.UID(deployment.Name + "-" + address), Labels: template.Labels},
		Spec:   template.Spec,
		Status: core.PodStatus{PodIP: address},
	}
	if ready {
		pod.Status.Conditions = []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}
	}
	return pod
}

func (c *probeCluster) remaining(t *testing.T) []string {
	t.Helper()
	listed, err := c.client.AppsV1().Deployments("fixture").List(t.Context(), meta.ListOptions{LabelSelector: networkProbeRole})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, deployment := range listed.Items {
		names = append(names, deployment.Name)
	}
	return names
}

// The connector proves NetworkPolicy enforcement when its client reaches the
// server's open port and not its closed one while the same server listens on
// both, and it removes its probes, including those of an earlier round.
func TestConnectorProbesNetworkPolicy(t *testing.T) {
	leftover := &apps.Deployment{ObjectMeta: meta.ObjectMeta{Name: "codename-network-probe-server", Namespace: "fixture",
		Labels: map[string]string{networkProbeRole: "server"}}}
	cluster, executor := newProbeCluster(t, probeScenario{server: true, client: true}, leftover)
	if !executor.networkPolicyEnforced(t.Context()) {
		t.Fatal("an enforced policy was not proved")
	}
	if names := cluster.remaining(t); len(names) != 0 {
		t.Fatalf("probe Deployments remain: %v", names)
	}
	if len(cluster.created) != 2 {
		t.Fatalf("probe Deployments created = %d", len(cluster.created))
	}
	for _, deployment := range cluster.created {
		checkProbeWorkloadPolicy(t, deployment)
	}
	// The chart's policy selects the server and the client by role.
	server, client := cluster.created[0], cluster.created[1]
	environment := client.Spec.Template.Spec.Containers[0].Env
	if server.Spec.Template.Labels[networkProbeRole] != "server" || client.Spec.Template.Labels[networkProbeRole] != "client" ||
		!slices.Contains(environment, core.EnvVar{Name: "OPEN", Value: "http://[fd00::7]:8080/hostname"}) ||
		!slices.Contains(environment, core.EnvVar{Name: "CLOSED", Value: "http://[fd00::7]:8081/hostname"}) {
		t.Fatalf("probe client does not target the server's two ports: %+v", environment)
	}
}

func TestConnectorProbeCleanupFailureInvalidatesEvidence(t *testing.T) {
	for _, verb := range []string{"list", "delete"} {
		t.Run(verb, func(t *testing.T) {
			cluster, executor := newProbeCluster(t, probeScenario{server: true, client: true})
			var attempted int
			cluster.client.PrependReactor(verb, "deployments", func(action k8stesting.Action) (bool, kuberuntime.Object, error) {
				if len(cluster.created) != 2 {
					return false, nil, nil
				}
				attempted++
				if verb == "delete" && action.(k8stesting.DeleteAction).GetName() != "codename-network-probe-client" {
					return false, nil, nil
				}
				return true, nil, errors.New("probe cleanup failed")
			})
			if executor.networkPolicyEnforced(t.Context()) {
				t.Fatal("the connector proved enforcement after cleanup failed")
			}
			want := 1
			if verb == "delete" {
				want = 2
			}
			if attempted != want {
				t.Fatalf("cleanup %s attempts = %d, want %d", verb, attempted, want)
			}
		})
	}
}

func TestConnectorProbeCleanupWaitsForPods(t *testing.T) {
	deployment := &apps.Deployment{ObjectMeta: meta.ObjectMeta{Name: "codename-network-probe-server", Namespace: "fixture",
		UID: "probe-deployment", Labels: map[string]string{networkProbeRole: "server"}}}
	pod := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: deployment.Name + "-pod", Namespace: deployment.Namespace,
		Labels: deployment.Labels}}
	cluster, executor := newProbeCluster(t, probeScenario{keepPods: true}, deployment, pod)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if executor.removeNetworkProbes(ctx) {
		t.Fatal("cleanup succeeded with a remaining probe Pod")
	}
	if names := cluster.remaining(t); len(names) != 0 {
		t.Fatalf("the Deployment should have been removed: %v", names)
	}
	if err := cluster.client.CoreV1().Pods(pod.Namespace).Delete(t.Context(), pod.Name, meta.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if !executor.removeNetworkProbes(t.Context()) {
		t.Fatal("cleanup failed after the probe Pod disappeared")
	}
}

// checkProbeWorkloadPolicy fails unless a probe runs under the workload
// ServiceAccount and the Pod Security limits of an application revision.
func checkProbeWorkloadPolicy(t *testing.T, deployment *apps.Deployment) {
	t.Helper()
	pod := deployment.Spec.Template.Spec
	if len(pod.Containers) != 1 {
		t.Fatalf("probe %s runs %d containers", deployment.Name, len(pod.Containers))
	}
	security, container := pod.SecurityContext, pod.Containers[0]
	if len(pod.Volumes) != 0 || pod.ServiceAccountName != "codename-workload" ||
		pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken || container.Image != networkProbeImage ||
		security == nil || security.RunAsNonRoot == nil || !*security.RunAsNonRoot || security.SeccompProfile == nil ||
		container.SecurityContext == nil || *container.SecurityContext.AllowPrivilegeEscalation ||
		!slices.Equal(container.SecurityContext.Capabilities.Drop, []core.Capability{"ALL"}) {
		t.Fatalf("probe %s breaks the workload or Pod Security policy: %+v", deployment.Name, pod)
	}
}

// Without proof that only the policy refused the closed port the connector
// reports no enforcement, and it still removes its probes.
func TestConnectorProbeWithoutProofIsNotEnforcement(t *testing.T) {
	for name, scenario := range map[string]probeScenario{
		"a client that reaches the closed port": {server: true},
		"a server that never listens":           {client: true},
		"a server that stops listening": {server: true, client: true, afterClient: func(c *probeCluster, server *core.Pod) {
			server.Status.Conditions = nil
			if err := c.client.Tracker().Update(core.SchemeGroupVersion.WithResource("pods"), server, server.Namespace); err != nil {
				t.Error(err)
			}
		}},
		"a server replaced while the client probes": {server: true, client: true, afterClient: func(c *probeCluster, server *core.Pod) {
			pods := core.SchemeGroupVersion.WithResource("pods")
			replacement := c.pod(c.created[0], "fd00::8", true)
			replacement.Name += "-replacement"
			if c.client.Tracker().Delete(pods, server.Namespace, server.Name) != nil || c.client.Tracker().Add(replacement) != nil {
				t.Error("the server Pod was not replaced")
			}
		}},
	} {
		cluster, executor := newProbeCluster(t, scenario)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		enforced := executor.networkPolicyEnforced(ctx)
		cancel()
		if enforced {
			t.Errorf("%s proved enforcement", name)
		}
		if names := cluster.remaining(t); len(names) != 0 {
			t.Errorf("%s left probe Deployments: %v", name, names)
		}
		if !scenario.server && len(cluster.created) != 1 {
			t.Errorf("%s still started a client", name)
		}
	}
	cluster, executor := newProbeCluster(t, probeScenario{server: true, client: true})
	executor.config.NetworkProbeImage = ""
	if executor.networkPolicyEnforced(t.Context()) || len(cluster.created) != 0 {
		t.Fatal("a connector without a probe image proved enforcement")
	}
}

// Only a probe image pinned by digest configures the connector.
func TestConnectorProbeImageIsPinned(t *testing.T) {
	repository, digest, _ := strings.Cut(networkProbeImage, "@")
	for image, valid := range map[string]bool{
		"":                                   true,
		networkProbeImage:                    true,
		repository + ":1.37.0":               false,
		path.Base(repository) + "@" + digest: false,
	} {
		config := fixtureConfig(runtime.ProfileGateway)
		config.NetworkProbeImage = image
		if _, err := New(&rest.Config{Host: "https://fixture.test"}, config); (err == nil) != valid {
			t.Errorf("probe image %q: %v", image, err)
		}
	}
}
