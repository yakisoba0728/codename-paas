package runtime

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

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
	ServicePorts    []KubernetesPort
}

type KubernetesPort struct {
	Name string
	Port uint16
}

type KubernetesPlacement struct {
	Repository             string
	Port                   uint16
	Replicas               int32
	Hostname               ApprovedHostname
	Ports                  []KubernetesPort
	RoutePort              string
	FixedNode              string
	ExpectedActiveRevision ID
	ExclusiveVolume        bool
	SingleWriter           bool
	Readiness              KubernetesReadiness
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
	Ref                    ResourceRef
	RevisionID             ID
	Repository             string
	Digest                 Digest
	Port                   uint16
	Replicas               int32
	RestartOrdinal         uint64
	ExpectedActiveRevision ID
	Readiness              KubernetesReadiness
	Ports                  []KubernetesPort
}

func (a KubernetesRevision) Kind() work.ActionKind { return work.ActionEnsureRevision }
func (a KubernetesRevision) Resource() ResourceRef { return a.Ref }

func (a KubernetesRevision) Restart() bool { return a.ExpectedActiveRevision != (ID{}) }

func (a KubernetesRevision) Valid() bool {
	return ValidResource(a.Ref) && a.RevisionID != (ID{}) && a.Digest != (Digest{}) &&
		validate.OCIRepository(a.Repository) && a.Replicas > 0 && validKubernetesPorts(a.Ports, a.Port) && a.Readiness.valid() &&
		(a.Readiness == (KubernetesReadiness{}) || len(a.Ports) != 0 || a.Port != 0) &&
		(!a.Restart() || a.ExpectedActiveRevision == a.RevisionID)
}

type KubernetesRoute struct {
	Ref        ResourceRef
	RevisionID ID
	PortName   string
	Hostname   ApprovedHostname
	Profile    string
	Port       uint16
}

func (a KubernetesRoute) Kind() work.ActionKind { return work.ActionApplyRoute }
func (a KubernetesRoute) Resource() ResourceRef { return a.Ref }

func (a KubernetesRoute) Valid() bool {
	return ValidResource(a.Ref) && (a.Port > 0 || validKubernetesPortName(a.PortName)) && ValidKubernetesHostname(a.Hostname) &&
		(a.Profile == ProfileGateway || a.Profile == ProfileIngress)
}

type KubernetesRetirement struct {
	Ref          ResourceRef
	RevisionID   ID
	DrainTimeout time.Duration
}

func (a KubernetesRetirement) Kind() work.ActionKind { return work.ActionRetireRevision }
func (a KubernetesRetirement) Resource() ResourceRef { return a.Ref }

func (a KubernetesRetirement) Valid() bool {
	return ValidResource(a.Ref) && a.RevisionID != (ID{}) && a.DrainTimeout >= 0 &&
		a.DrainTimeout <= time.Hour && a.DrainTimeout%time.Second == 0
}

var kubernetesPortName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,13}[a-z0-9])?$`)

func validKubernetesPortName(name string) bool {
	return kubernetesPortName.MatchString(name) && !strings.Contains(name, "--")
}

func validKubernetesPorts(ports []KubernetesPort, legacy uint16) bool {
	seen := make(map[string]bool, len(ports))
	for _, port := range ports {
		if !validKubernetesPortName(port.Name) || port.Port == 0 || seen[port.Name] {
			return false
		}
		seen[port.Name] = true
	}
	return len(ports) == 0 || legacy == 0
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
