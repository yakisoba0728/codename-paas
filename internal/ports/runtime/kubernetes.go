package runtime

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	ProfileGateway = "gateway"
	ProfileIngress = "ingress"
)

var (
	ErrUnsupported      = errors.New("unsupported")
	ErrInvalidPlacement = errors.New("invalid runtime placement")
	ErrObservationOnly  = errors.New("runtime is observation-only")
)

type KubernetesObservation struct {
	Capabilities    CapabilitySet
	WeakHealthCheck bool
}

type KubernetesPlacement struct {
	Repository      string
	Port            uint16
	Replicas        int32
	Hostname        ApprovedHostname
	FixedNode       string
	ExclusiveVolume bool
	SingleWriter    bool
	Readiness       KubernetesReadiness
}

type KubernetesReadiness struct {
	Path            string
	IntervalSeconds int32
	TimeoutSeconds  int32
}

func (r KubernetesReadiness) valid() bool {
	if r == (KubernetesReadiness{}) {
		return true
	}
	if r.IntervalSeconds < 1 || r.IntervalSeconds > 300 || r.TimeoutSeconds < 1 || r.TimeoutSeconds > 60 {
		return false
	}
	if r.Path == "" {
		return true
	}
	if len(r.Path) > 1024 || !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") || strings.ContainsAny(r.Path, "\\#") {
		return false
	}
	_, err := url.ParseRequestURI(r.Path)
	return err == nil
}

type KubernetesRevision struct {
	Ref        ResourceRef
	RevisionID ID
	Repository string
	Digest     Digest
	Port       uint16
	Replicas   int32
	Readiness  KubernetesReadiness
}

func (a KubernetesRevision) Kind() work.ActionKind { return work.ActionEnsureRevision }
func (a KubernetesRevision) Resource() ResourceRef { return a.Ref }

func (a KubernetesRevision) Valid() bool {
	return ValidResource(a.Ref) && a.RevisionID != (ID{}) && a.Digest != (Digest{}) &&
		validate.OCIRepository(a.Repository) && a.Port > 0 && a.Replicas > 0 && a.Readiness.valid()
}

type KubernetesRoute struct {
	Ref      ResourceRef
	Hostname ApprovedHostname
	Profile  string
	Port     uint16
}

func (a KubernetesRoute) Kind() work.ActionKind { return work.ActionApplyRoute }
func (a KubernetesRoute) Resource() ResourceRef { return a.Ref }

func (a KubernetesRoute) Valid() bool {
	return ValidResource(a.Ref) && a.Port > 0 && ValidKubernetesHostname(a.Hostname) &&
		(a.Profile == ProfileGateway || a.Profile == ProfileIngress)
}

func (c CapabilitySet) AllowsKubernetesHostname(host ApprovedHostname) bool {
	if c.RoutingProfile != ProfileGateway || c.GatewayHostname == "" {
		return true
	}
	if suffix, wildcard := strings.CutPrefix(c.GatewayHostname, "*."); wildcard {
		return strings.HasSuffix(string(host), "."+suffix)
	}
	return c.GatewayHostname == string(host)
}

func ValidKubernetesHostname(host ApprovedHostname) bool {
	return validate.ApplicationHostname(string(host))
}
