package kubernetes

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"strconv"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// The connector chart's NetworkPolicy admits the probe client to the probe
// server's open port only (deploy/helm/kubernetes/connector/templates/network-probe.yaml).
const (
	networkProbeRole    = domain + "network-probe"
	networkProbeRound   = domain + "network-probe-round"
	networkProbeOpen    = 8080
	networkProbeClosed  = 8081
	networkProbeStart   = 2 * time.Minute
	networkProbeVerdict = time.Minute
	networkProbeCleanup = 30 * time.Second
)

// networkPolicyEnforced proves that the cluster enforces NetworkPolicy. A
// server listens on two ports and the chart's policy admits the client to one.
// The client becomes ready only while it reaches the open port and not the
// closed one, and the same server must still listen on both afterwards, so
// only the policy can have refused the closed port.
func (e *Executor) networkPolicyEnforced(ctx context.Context) (enforced bool) {
	if e.config.NetworkProbeImage == "" {
		return false
	}
	defer func() {
		if !e.removeNetworkProbes(context.WithoutCancel(ctx)) {
			enforced = false
		}
	}()
	if !e.removeNetworkProbes(ctx) {
		return false
	}
	round := rand.Text()
	serve := fmt.Sprintf("httpd -p %d -h /etc && exec httpd -f -p %d -h /etc", networkProbeClosed, networkProbeOpen)
	listening := fmt.Sprintf("wget -q -T 1 -O /dev/null http://127.0.0.1:%d/hostname && wget -q -T 1 -O /dev/null http://127.0.0.1:%d/hostname",
		networkProbeOpen, networkProbeClosed)
	if !e.startNetworkProbe(ctx, "server", round, []string{"sh", "-c", serve}, nil, listening) {
		return false
	}
	server, ok := e.readyNetworkProbe(ctx, "server", round, networkProbeStart)
	if !ok {
		return false
	}
	url := func(port int) string {
		return "http://" + net.JoinHostPort(server.Status.PodIP, strconv.Itoa(port)) + "/hostname"
	}
	environment := []core.EnvVar{{Name: "OPEN", Value: url(networkProbeOpen)}, {Name: "CLOSED", Value: url(networkProbeClosed)}}
	verdict := `wget -q -T 2 -O /dev/null "$OPEN" && ! wget -q -T 2 -O /dev/null "$CLOSED"`
	if !e.startNetworkProbe(ctx, "client", round, []string{"sleep", "3600"}, environment, verdict) {
		return false
	}
	if _, ok := e.readyNetworkProbe(ctx, "client", round, networkProbeVerdict); !ok {
		return false
	}
	served, ok := e.readyNetworkProbe(ctx, "server", round, 0)
	return ok && served.UID == server.UID
}

// startNetworkProbe runs a probe under the workload ServiceAccount and the
// same admission and Pod Security limits as an application revision.
func (e *Executor) startNetworkProbe(ctx context.Context, role, round string, command []string, environment []core.EnvVar, ready string) bool {
	selector := map[string]string{networkProbeRole: role, networkProbeRound: round}
	period := int32(1)
	if role == "client" {
		period = 2
	}
	deployment := &apps.Deployment{
		ObjectMeta: meta.ObjectMeta{Name: "codename-network-probe-" + role, Namespace: e.config.Namespace,
			Labels: map[string]string{managedBy: manager, networkProbeRole: role}},
		Spec: apps.DeploymentSpec{
			Replicas: new(int32(1)),
			Selector: &meta.LabelSelector{MatchLabels: selector},
			Template: core.PodTemplateSpec{
				ObjectMeta: meta.ObjectMeta{Labels: selector},
				Spec: core.PodSpec{
					ServiceAccountName:            e.config.WorkloadServiceAccount,
					AutomountServiceAccountToken:  new(false),
					EnableServiceLinks:            new(false),
					TerminationGracePeriodSeconds: new(int64(1)),
					SecurityContext: &core.PodSecurityContext{
						RunAsNonRoot: new(true), RunAsUser: new(int64(runtime.WorkloadUID)), RunAsGroup: new(int64(runtime.WorkloadGID)),
						SeccompProfile: &core.SeccompProfile{Type: core.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []core.Container{{
						Name: "probe", Image: e.config.NetworkProbeImage, Command: command, Env: environment,
						SecurityContext: &core.SecurityContext{
							AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true), Capabilities: &core.Capabilities{Drop: []core.Capability{"ALL"}},
						},
						ReadinessProbe: &core.Probe{
							ProbeHandler:  core.ProbeHandler{Exec: &core.ExecAction{Command: []string{"sh", "-c", ready}}},
							PeriodSeconds: period, TimeoutSeconds: 5, SuccessThreshold: 2, FailureThreshold: 1,
						},
					}},
				},
			},
		},
	}
	_, err := e.kube.AppsV1().Deployments(e.config.Namespace).Create(ctx, deployment, meta.CreateOptions{})
	return err == nil
}

// readyNetworkProbe returns the round's ready probe Pod of the role. A zero
// timeout looks once.
func (e *Executor) readyNetworkProbe(ctx context.Context, role, round string, timeout time.Duration) (*core.Pod, bool) {
	selector := labels.SelectorFromSet(labels.Set{networkProbeRole: role, networkProbeRound: round}).String()
	var ready *core.Pod
	look := func(ctx context.Context) (bool, error) {
		pods, err := e.kube.CoreV1().Pods(e.config.Namespace).List(ctx, meta.ListOptions{LabelSelector: selector})
		if err != nil {
			return false, nil
		}
		for i := range pods.Items {
			if pod := &pods.Items[i]; readyPod(pod) && pod.Status.PodIP != "" {
				ready = pod
				return true, nil
			}
		}
		return false, nil
	}
	if timeout == 0 {
		ok, _ := look(ctx)
		return ready, ok
	}
	err := wait.PollUntilContextTimeout(ctx, time.Second, timeout, true, look)
	return ready, err == nil
}

// removeNetworkProbes deletes every probe Deployment, including those an
// earlier round left behind.
func (e *Executor) removeNetworkProbes(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, networkProbeCleanup)
	defer cancel()
	deployments := e.kube.AppsV1().Deployments(e.config.Namespace)
	pods := e.kube.CoreV1().Pods(e.config.Namespace)
	selector := meta.ListOptions{LabelSelector: networkProbeRole}
	listed, err := deployments.List(ctx, selector)
	if err != nil {
		return false
	}
	removed := true
	for _, deployment := range listed.Items {
		err := deployments.Delete(ctx, deployment.Name, meta.DeleteOptions{
			PropagationPolicy: new(meta.DeletePropagationForeground),
			Preconditions:     &meta.Preconditions{UID: &deployment.UID},
		})
		removed = removed && (err == nil || apierrors.IsNotFound(err))
	}
	if !removed {
		return false
	}
	err = wait.PollUntilContextCancel(ctx, 250*time.Millisecond, true, func(ctx context.Context) (bool, error) {
		remaining, err := deployments.List(ctx, selector)
		if err != nil || len(remaining.Items) != 0 {
			return false, err
		}
		left, err := pods.List(ctx, selector)
		return err == nil && len(left.Items) == 0, err
	})
	return err == nil
}
