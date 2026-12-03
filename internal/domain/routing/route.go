// Package routing authorizes application routes and management ingress.
package routing

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type IngressPath string

const (
	DirectEdge       IngressPath = "edge"
	CloudflareTunnel IngressPath = "tunnel"
	Tailnet          IngressPath = "tailnet"
	Local            IngressPath = "local"
	PrivateLAN       IngressPath = "lan"
)

type CertificateOwner string

const (
	TraefikACME    CertificateOwner = "traefik-acme"
	CertManager    CertificateOwner = "cert-manager"
	Cloudflare     CertificateOwner = "cloudflare"
	TailscaleServe CertificateOwner = "tailscale-serve"
)

type Scope struct {
	Installation runtime.ID
	Organization runtime.ID
	Environment  runtime.ID
	Application  runtime.ID
	Target       runtime.TargetRef
	Namespace    string
}

type RouteSpec struct {
	Scope
	Resource runtime.ResourceRef
	Host     runtime.ApprovedHostname
	Path     IngressPath
	Service  string
	Port     string
}

// HostClaim joins the global name reservation to a trusted verification of
// domain control. Management and reserved names have no application route.
type HostClaim struct {
	Host         runtime.ApprovedHostname
	Installation runtime.ID
	Organization runtime.ID
	Route        runtime.ID
}

// BackendBinding describes the approved application service at the requested
// generation. It is resolved from authorized inventory, never from URLs in a request.
type BackendBinding struct {
	Scope
	Resource         runtime.ResourceRef
	Service          string
	Port             string
	Path             IngressPath
	ServicePort      uint16
	Endpoints        []runtime.ApprovedEndpoint
	Capabilities     runtime.CapabilitySet
	GatewayNamespace string
	TLS              KubernetesTLS
}

type KubernetesTLS struct {
	Host      runtime.ApprovedHostname
	Namespace string
	Issuer    string
	Secret    string
	ExpiresAt time.Time
}

type Authority interface {
	HostClaim(context.Context, runtime.ApprovedHostname) (HostClaim, error)
	Backend(context.Context, RouteSpec) (BackendBinding, error)
}

type RoutePlan struct {
	spec    RouteSpec
	backend BackendBinding
	owner   CertificateOwner
}

func (p RoutePlan) Ingress() IngressPath          { return p.spec.Path }
func (p RoutePlan) Certificate() CertificateOwner { return p.owner }

func validHost(host runtime.ApprovedHostname) bool {
	name, err := validate.DNSName(string(host))
	if err != nil || name != string(host) || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) >= 4 && label[2:4] == "--" && !strings.HasPrefix(label, "xn--") {
			return false
		}
	}
	return true
}

func (s RouteSpec) valid() bool {
	return validHost(s.Host) && s.Installation != (runtime.ID{}) && s.Organization != (runtime.ID{}) &&
		s.Environment != (runtime.ID{}) && s.Application != (runtime.ID{}) &&
		s.Target.TargetID != (runtime.ID{}) && s.Target.AgentID != (runtime.ID{}) &&
		s.Resource.ID != (runtime.ID{}) && s.Resource.Generation > 0 && s.Resource.Fence > 0 &&
		validLabel(s.Service) && validLabel(s.Port)
}

func validLabel(label string) bool {
	name, err := validate.DNSName(label)
	return err == nil && name == label && !strings.Contains(label, ".")
}

// Authorize checks current ownership and backend binding before creating work.
func Authorize(ctx context.Context, authority Authority, spec RouteSpec, now time.Time) (RoutePlan, error) {
	if authority == nil || now.IsZero() || !spec.valid() {
		return RoutePlan{}, errcode.REQ006
	}
	claim, err := authority.HostClaim(ctx, spec.Host)
	if err != nil {
		return RoutePlan{}, errcode.New(errcode.ROUTE001, err)
	}
	if claim.Host != spec.Host || claim.Installation != spec.Installation || claim.Organization != spec.Organization ||
		claim.Route != spec.Resource.ID {
		return RoutePlan{}, errcode.ROUTE001
	}
	backend, err := authority.Backend(ctx, spec)
	if err != nil {
		return RoutePlan{}, errcode.New(errcode.ROUTE002, err)
	}
	if !backend.matches(spec) {
		return RoutePlan{}, errcode.ROUTE002
	}
	owner, err := certificateOwner(spec, backend, now)
	if err != nil {
		return RoutePlan{}, err
	}
	backend.Endpoints = slices.Clone(backend.Endpoints)
	return RoutePlan{spec: spec, backend: backend, owner: owner}, nil
}

func (b BackendBinding) matches(spec RouteSpec) bool {
	return b.Scope == spec.Scope && b.Resource == spec.Resource && b.Service == spec.Service &&
		b.Port == spec.Port && b.Path == spec.Path && b.ServicePort != 0 && b.Capabilities.Runtime == spec.Target.Kind &&
		!b.Capabilities.Unsupported && len(b.Capabilities.Diagnostics) == 0
}

func certificateOwner(spec RouteSpec, backend BackendBinding, now time.Time) (CertificateOwner, error) {
	switch spec.Target.Kind {
	case work.RuntimeDocker:
		if spec.Namespace != "" || len(backend.Endpoints) == 0 {
			return "", errcode.ROUTE002
		}
		switch spec.Path {
		case DirectEdge:
			return TraefikACME, nil
		case CloudflareTunnel:
			return Cloudflare, nil
		case Tailnet, Local, PrivateLAN:
			return "", runtime.ErrUnsupported
		}
	case work.RuntimeKubernetes:
		if spec.Path != DirectEdge {
			break
		}
		action := kubernetesAction(spec, backend)
		tls := backend.TLS
		if !action.Valid() || !validLabel(spec.Namespace) || !backend.matchesTLSNamespace(spec.Namespace) ||
			tls.Host != spec.Host || tls.Issuer == "" || tls.Secret == "" || !tls.ExpiresAt.After(now) {
			return "", errcode.ROUTE002
		}
		return CertManager, nil
	case work.RuntimeSwarm:
		return "", runtime.ErrUnsupported
	}
	return "", runtime.ErrUnsupported
}

func (b BackendBinding) matchesTLSNamespace(applicationNamespace string) bool {
	expected := applicationNamespace
	if b.Capabilities.RoutingProfile == runtime.ProfileGateway && b.GatewayNamespace != "" {
		expected = b.GatewayNamespace
	}
	return validLabel(expected) && b.TLS.Namespace == expected
}

func kubernetesAction(spec RouteSpec, backend BackendBinding) runtime.KubernetesRoute {
	return runtime.KubernetesRoute{
		Ref: spec.Resource, Hostname: spec.Host, Profile: backend.Capabilities.RoutingProfile, Port: backend.ServicePort,
	}
}

func (p RoutePlan) KubernetesAction() (runtime.KubernetesRoute, error) {
	if p.owner != CertManager {
		return runtime.KubernetesRoute{}, runtime.ErrUnsupported
	}
	return kubernetesAction(p.spec, p.backend), nil
}

// ValidPublicHost checks an application hostname without resolving ownership.
func ValidPublicHost(host string) bool {
	return validHost(runtime.ApprovedHostname(host))
}
