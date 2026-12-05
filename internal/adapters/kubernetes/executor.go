// Package kubernetes applies the cluster connector's verified runtime actions.
package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/typed/apis/v1"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	manager   = "codename-kubernetes"
	domain    = "codename.example/"
	managedBy = "app.kubernetes.io/managed-by"
)

var (
	ErrForeignResource = errcode.New(errcode.RES002, errors.New("resource is outside Kubernetes connector ownership"))
	ErrStaleResource   = errcode.New(errcode.AGENT003, errors.New("stale Kubernetes resource generation or fence"))
	ErrBackend         = errcode.New(errcode.RUN002, errors.New("unavailable Kubernetes route backend"))
)

type Config struct {
	Target                    runtime.TargetRef
	Installation              runtime.ID
	Namespace                 string
	WorkloadServiceAccount    string
	Profile                   string
	EnableExperimentalIngress bool
	Class                     string
	Controller                string
	Gateway                   string
	GatewayName               string `json:"gatewayName"`
	GatewayNamespace          string `json:"gatewayNamespace"`
	// GatewayListener comes from the approved ClusterPlan. Listener is the local connector setting.
	GatewayListener string `json:"gatewayListener"`
	Listener        string `json:"listener,case:ignore"`
	TLSSecret       string
	// NetworkProbeImage runs the connector's NetworkPolicy probe. It is pinned
	// by digest; without it NetworkPolicy enforcement stays unproved.
	NetworkProbeImage string `json:"networkProbeImage"`
	Evidence          func(context.Context, runtime.TargetRef) Evidence
	Probe             runtime.DataPlaneProbe
	RolloutTimeout    time.Duration
}

// Evidence is what the connector proved about its cluster (ProveEvidence), or
// what a caller supplies in Config for the configured target.
type Evidence struct {
	ExpiresAt              time.Time
	NetworkPolicyEnforced  bool
	SecretsEncrypted       bool
	RestrictedRBAC         bool
	CertificateReady       bool
	IngressControllerReady bool
	rbacIssue              string
	namespaceWatch         *namespaceWatch
}

type Executor struct {
	config    Config
	lifecycle sync.Mutex
	kube      kubernetes.Interface
	gateway   gatewayclient.GatewayV1Interface
	proof     *evidenceProof
}

var _ runtime.RuntimeExecutor = (*Executor)(nil)

type ServiceAccount struct {
	Server    string `json:"server"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
}

func OpenServiceAccount(ctx context.Context, account ServiceAccount, config Config) (*Executor, error) {
	server, err := url.Parse(account.Server)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil ||
		(server.Path != "" && server.Path != "/") || server.RawQuery != "" || server.ForceQuery || server.Fragment != "" ||
		!filepath.IsAbs(account.CAFile) || !filepath.IsAbs(account.TokenFile) {
		return nil, errors.New("invalid Kubernetes service account configuration")
	}
	executor, err := New(&rest.Config{
		Host: server.String(), BearerTokenFile: account.TokenFile,
		TLSClientConfig: rest.TLSClientConfig{CAFile: account.CAFile},
	}, config)
	if err != nil {
		return nil, err
	}
	if _, err := executor.kube.CoreV1().Namespaces().Get(ctx, config.Namespace, meta.GetOptions{}); err != nil {
		return nil, err
	}
	return executor, nil
}

func New(clientConfig *rest.Config, config Config) (*Executor, error) {
	if config.WorkloadServiceAccount == "" {
		config.WorkloadServiceAccount = "codename-workload"
	}
	if config.GatewayName == "" {
		config.GatewayName = config.Gateway
	}
	if config.GatewayNamespace == "" {
		config.GatewayNamespace = config.Namespace
	}
	if clientConfig == nil || !config.valid() {
		return nil, errors.New("invalid Kubernetes connector configuration")
	}
	kube, err := kubernetes.NewForConfig(clientConfig)
	if err != nil {
		return nil, err
	}
	gateway, err := gatewayclient.NewForConfig(clientConfig)
	if err != nil {
		return nil, err
	}
	return &Executor{config: config, kube: kube, gateway: gateway}, nil
}

func (c Config) valid() bool {
	if c.RolloutTimeout < 0 || c.RolloutTimeout > time.Minute || c.Target.Kind != work.RuntimeKubernetes || c.Target.TargetID == (work.ID{}) ||
		c.Target.AgentID == (work.ID{}) || c.Installation == (work.ID{}) ||
		len(validation.IsDNS1123Label(c.Namespace)) > 0 || len(validation.IsDNS1123Subdomain(c.WorkloadServiceAccount)) > 0 ||
		c.Controller == "" ||
		len(validation.IsDNS1123Subdomain(c.Class)) > 0 || len(validation.IsDNS1123Subdomain(c.TLSSecret)) > 0 || !pinnedImage(c.NetworkProbeImage) {
		return false
	}
	switch c.Profile {
	case runtime.ProfileGateway:
		return (c.Gateway == "" || c.Gateway == c.GatewayName) &&
			len(validation.IsDNS1123Subdomain(c.GatewayName)) == 0 &&
			len(validation.IsDNS1123Label(c.GatewayNamespace)) == 0 &&
			len(validation.IsDNS1123Subdomain(c.Listener)) == 0
	case runtime.ProfileIngress:
		return c.EnableExperimentalIngress
	default:
		return false
	}
}

// pinnedImage accepts no image or one pinned by digest.
func pinnedImage(image string) bool {
	reference, err := validate.RegistryImage(image)
	return image == "" || err == nil && reference.Digest != ""
}

func (e *Executor) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	if kind := envelope.Target().Kind; kind != 0 && kind != work.RuntimeKubernetes {
		return reject(runtime.ResourceRef{}, errcode.RUN001)
	}
	if envelope.Target() != e.config.Target || envelope.Key().InstallationID != e.config.Installation {
		return reject(runtime.ResourceRef{}, errcode.AGENT003)
	}
	if envelope.Action() == nil || envelope.Action().Kind() == 0 {
		return reject(runtime.ResourceRef{}, errcode.RUN002)
	}
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	switch action := envelope.Action().(type) {
	case runtime.KubernetesRevision:
		return e.applyVerified(ctx, action.Resource(), "", func(ctx context.Context) error {
			spec := action.Spec()
			if spec.Stage == runtime.KubernetesRestart {
				return e.restartRevision(ctx, spec)
			}
			return e.applyRevision(ctx, spec)
		})
	case runtime.KubernetesRetirement:
		return e.applyVerified(ctx, action.Resource(), "", func(ctx context.Context) error {
			return e.retireRevision(ctx, action.Spec())
		})
	case runtime.KubernetesRoute:
		spec := action.Spec()
		if e.config.Profile != runtime.ProfileGateway {
			return reject(spec.Ref, errcode.New(errcode.RUN001, runtime.ErrUnsupported))
		}
		// A removal writes no host, so a listener narrowed after the route was
		// signed still lets its owned HTTPRoute be deleted.
		host := spec.Hostname
		if spec.Remove {
			host = ""
		}
		var start routeStart
		return e.applyVerified(ctx, spec.Ref, host, func(ctx context.Context) error {
			return e.applyRoute(ctx, spec, &start)
		})
	}
	return reject(runtime.ResourceRef{}, errcode.New(errcode.RUN001, runtime.ErrUnsupported))
}

func reject(ref runtime.ResourceRef, err error) (runtime.Receipt, error) {
	return runtime.Receipt{Outcome: runtime.OutcomeRejected, Resource: ref, Code: string(errcode.Of(err))}, err
}

func (e *Executor) applyVerified(ctx context.Context, ref runtime.ResourceRef, host runtime.ApprovedHostname, apply func(context.Context) error) (runtime.Receipt, error) {
	retried, err := retryConflict(ctx, func(ctx context.Context) error {
		capability, err := e.VerifyCluster(ctx, e.config.Target)
		if err != nil {
			if errors.Is(err, errcode.RUN002) {
				return err
			}
			return fmt.Errorf("%w: %w: %w", errcode.RUN002, runtime.ErrObservationOnly, err)
		}
		if host != "" && !capability.AllowsKubernetesHostname(host) {
			return fmt.Errorf("%w: %w: gateway_hostname", errcode.RUN002, runtime.ErrObservationOnly)
		}
		return apply(ctx)
	})
	if err != nil {
		code := errcode.Of(err)
		// A route restore read back as the state before the first attempt
		// (R-KR12) leaves no effect, even after a conflict retry.
		if code == errcode.ROUTE002 || !retried && code != errcode.PLATFORM001 && code != errcode.WORK002 {
			return reject(ref, err)
		}
		return runtime.Receipt{Outcome: runtime.OutcomeUnknown, Resource: ref, Code: string(errcode.WORK002)}, errcode.New(errcode.WORK002, err)
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: ref, ObservedAt: time.Now().UTC()}, nil
}

func retryConflict(ctx context.Context, apply func(context.Context) error) (bool, error) {
	var last error
	var retried bool
	err := wait.ExponentialBackoffWithContext(ctx, retry.DefaultBackoff, func(ctx context.Context) (bool, error) {
		last = apply(ctx)
		if apierrors.IsConflict(last) {
			retried = true
			return false, nil
		}
		return last == nil, last
	})
	if ctx.Err() == nil && wait.Interrupted(err) && last != nil {
		return retried, last
	}
	return retried, err
}
