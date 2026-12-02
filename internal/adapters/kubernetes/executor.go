// Package kubernetes applies the cluster connector's verified runtime actions.
package kubernetes

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	gatewayclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned/typed/apis/v1"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const (
	manager   = "codename-kubernetes"
	domain    = "codename.example/"
	managedBy = "app.kubernetes.io/managed-by"
)

var (
	ErrWrongTarget     = errors.New("wrong Kubernetes target")
	ErrForeignResource = errors.New("resource is outside Kubernetes connector ownership")
	ErrStaleResource   = errors.New("stale Kubernetes resource generation or fence")
	ErrBackend         = errors.New("unavailable Kubernetes route backend")
)

type Config struct {
	Target                    runtime.TargetRef
	Installation              runtime.ID
	Namespace                 string
	Profile                   string
	EnableExperimentalIngress bool
	Class                     string
	Controller                string
	Gateway                   string
	Listener                  string
	TLSSecret                 string
	Evidence                  func(context.Context, runtime.TargetRef) Evidence
	Probe                     runtime.DataPlaneProbe
}

// Evidence comes from the verifier for the configured target and certificate.
type Evidence struct {
	ExpiresAt              time.Time
	NetworkPolicyEnforced  bool
	SecretsEncrypted       bool
	RestrictedRBAC         bool
	CertificateReady       bool
	IngressControllerReady bool
}

type Executor struct {
	config  Config
	kube    kubernetes.Interface
	gateway gatewayclient.GatewayV1Interface
}

var _ runtime.RuntimeExecutor = (*Executor)(nil)

func New(clientConfig *rest.Config, config Config) (*Executor, error) {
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
	if c.Target.Kind != work.RuntimeKubernetes || c.Target.TargetID == (work.ID{}) ||
		c.Target.AgentID == (work.ID{}) || c.Installation == (work.ID{}) ||
		len(validation.IsDNS1123Label(c.Namespace)) > 0 || c.Controller == "" ||
		len(validation.IsDNS1123Subdomain(c.Class)) > 0 || len(validation.IsDNS1123Subdomain(c.TLSSecret)) > 0 {
		return false
	}
	switch c.Profile {
	case runtime.ProfileGateway:
		return len(validation.IsDNS1123Subdomain(c.Gateway)) == 0 && len(validation.IsDNS1123Label(c.Listener)) == 0
	case runtime.ProfileIngress:
		return c.EnableExperimentalIngress
	default:
		return false
	}
}

func (e *Executor) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	if envelope.Target() != e.config.Target || envelope.Key().InstallationID != e.config.Installation {
		return reject(runtime.ResourceRef{}, "wrong_target", ErrWrongTarget)
	}
	switch action := envelope.Action().(type) {
	case runtime.KubernetesRevision:
		if action.Valid() {
			return e.applyVerified(ctx, action.Ref, func(ctx context.Context) error {
				return e.applyRevision(ctx, action)
			})
		}
	case runtime.KubernetesRoute:
		if action.Valid() && action.Profile == e.config.Profile {
			return e.applyVerified(ctx, action.Ref, func(ctx context.Context) error {
				return e.applyRoute(ctx, action)
			})
		}
	}
	return reject(runtime.ResourceRef{}, "unsupported", runtime.ErrUnsupported)
}

func reject(ref runtime.ResourceRef, code string, err error) (runtime.Receipt, error) {
	return runtime.Receipt{Outcome: runtime.OutcomeRejected, Resource: ref, Code: code}, err
}

func (e *Executor) applyVerified(ctx context.Context, ref runtime.ResourceRef, apply func(context.Context) error) (runtime.Receipt, error) {
	capability, err := e.Capabilities(ctx, e.config.Target)
	if err != nil {
		return reject(ref, "observation_only", err)
	}
	if len(capability.Diagnostics) > 0 {
		return reject(ref, "observation_only", fmt.Errorf("%w: %s", runtime.ErrObservationOnly, capability.Diagnostics[0].Field))
	}
	retried, err := retryConflict(ctx, apply)
	if err != nil {
		switch {
		case retried:
			return runtime.Receipt{Outcome: runtime.OutcomeUnknown, Resource: ref, Code: "apply_failed"}, err
		case errors.Is(err, ErrForeignResource), errors.Is(err, ErrStaleResource):
			return reject(ref, "ownership", err)
		case errors.Is(err, runtime.ErrUnsupported):
			return reject(ref, "unsupported", err)
		case errors.Is(err, ErrBackend):
			return reject(ref, "backend_unavailable", err)
		}
		return runtime.Receipt{Outcome: runtime.OutcomeUnknown, Resource: ref, Code: "apply_failed"}, err
	}
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: ref, Code: "applied", ObservedAt: time.Now().UTC()}, nil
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
