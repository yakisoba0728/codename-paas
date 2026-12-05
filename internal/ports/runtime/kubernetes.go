package runtime

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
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

const KubernetesNodeEquals = "Equals"

type KubernetesNodeLabel struct {
	Key   string
	Value string
}

type KubernetesNodeRequirement struct {
	Key      string
	Value    string
	Operator string
}

type KubernetesEnvironment struct {
	Key, Value string
}

type KubernetesPlacement struct {
	Repository             string
	Port                   uint16
	Replicas               int32
	Ports                  []KubernetesPort
	FixedNode              string
	ExclusiveVolume        bool
	SingleWriter           bool
	Readiness              KubernetesReadiness
	Environment            []KubernetesEnvironment
	NodeRequirements       []KubernetesNodeRequirement
	ExpectedActiveRevision ID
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

type KubernetesRevisionStage uint8

const (
	KubernetesPrepare KubernetesRevisionStage = iota + 1
	KubernetesShift
	KubernetesRestart
)

type KubernetesRevisionSpec struct {
	Stage                    KubernetesRevisionStage
	ExpectedActiveRevisionID ID
	Ref                      ResourceRef
	RevisionID               ID
	Repository               string
	Digest                   Digest
	Port                     uint16
	Replicas                 int32
	Readiness                KubernetesReadiness
	Ports                    []KubernetesPort
	Environment              []KubernetesEnvironment
	RequiredNodeLabels       []KubernetesNodeLabel
	RestartOrdinal           uint64
}

type KubernetesRevision struct {
	spec KubernetesRevisionSpec
}

func NewKubernetesRevision(spec KubernetesRevisionSpec) (KubernetesRevision, error) {
	if !spec.valid() {
		return KubernetesRevision{}, errcode.RUN002
	}
	spec.Ports = slices.Clone(spec.Ports)
	spec.RequiredNodeLabels = slices.Clone(spec.RequiredNodeLabels)
	spec.Environment = slices.Clone(spec.Environment)
	return KubernetesRevision{spec: spec}, nil
}

func (a KubernetesRevision) Kind() work.ActionKind {
	if a.spec.Ref.ID == (ID{}) {
		return 0
	}
	return work.ActionEnsureRevision
}

func (a KubernetesRevision) Resource() ResourceRef { return a.spec.Ref }

func (a KubernetesRevision) Spec() KubernetesRevisionSpec {
	spec := a.spec
	spec.Ports = slices.Clone(spec.Ports)
	spec.RequiredNodeLabels = slices.Clone(spec.RequiredNodeLabels)
	spec.Environment = slices.Clone(spec.Environment)
	return spec
}

func (a KubernetesRevisionSpec) valid() bool {
	if !a.validStage() {
		return false
	}
	return ValidResource(a.Ref) && a.RevisionID != (ID{}) && a.Digest != (Digest{}) &&
		validate.OCIRepository(a.Repository) && a.Replicas > 0 && validKubernetesPorts(a.Ports, a.Port) && a.Readiness.valid() &&
		validKubernetesNodeLabels(a.RequiredNodeLabels) && validKubernetesEnvironment(a.Environment) &&
		(a.Readiness == (KubernetesReadiness{}) || len(a.Ports) != 0 || a.Port != 0)
}

var kubeLabelPart = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,61}[a-zA-Z0-9])?$`)

func validKubernetesNodeLabels(labels []KubernetesNodeLabel) bool {
	if len(labels) > 32 {
		return false
	}
	seen := make(map[string]bool, len(labels))
	for _, label := range labels {
		name := label.Key
		if prefix, suffix, hasPrefix := strings.Cut(name, "/"); hasPrefix {
			if len(prefix) > 253 || prefix != strings.ToLower(prefix) {
				return false
			}
			if _, err := validate.DNSName(prefix); err != nil || strings.HasSuffix(prefix, ".") {
				return false
			}
			name = suffix
		}
		if seen[label.Key] || !kubeLabelPart.MatchString(name) || label.Value != "" && !kubeLabelPart.MatchString(label.Value) {
			return false
		}
		seen[label.Key] = true
	}
	return true
}

var environmentName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,127}$`)

func validKubernetesEnvironment(environment []KubernetesEnvironment) bool {
	if len(environment) > 64 {
		return false
	}
	seen := make(map[string]bool, len(environment))
	for _, entry := range environment {
		if seen[entry.Key] || !environmentName.MatchString(entry.Key) || len(entry.Value) > 4096 || strings.ContainsRune(entry.Value, 0) {
			return false
		}
		seen[entry.Key] = true
	}
	return true
}

func (a KubernetesRevisionSpec) validStage() bool {
	switch a.Stage {
	case 0, KubernetesPrepare:
		return a.ExpectedActiveRevisionID == (ID{})
	case KubernetesShift:
		return true
	case KubernetesRestart:
		return a.ExpectedActiveRevisionID == a.RevisionID && a.RestartOrdinal != 0
	default:
		return false
	}
}

// KubernetesGatewayParent is the signed Gateway listener a route attaches to.
type KubernetesGatewayParent struct {
	Name, Namespace, Listener string
}

// KubernetesRouteSpec is the route resource's HTTPRoute (D-029 supplement).
// Ref is the route ID, route generation and fence; Placement names the stable
// Service whose port PortName is resolved on the node.
type KubernetesRouteSpec struct {
	Ref       ResourceRef
	Placement ID
	PortName  string
	Hostname  ApprovedHostname
	Remove    bool
	Namespace string
	Parent    KubernetesGatewayParent
}

type KubernetesRoute struct {
	spec KubernetesRouteSpec
}

func NewKubernetesRoute(spec KubernetesRouteSpec) (KubernetesRoute, error) {
	if !spec.valid() {
		return KubernetesRoute{}, errcode.RUN002
	}
	return KubernetesRoute{spec: spec}, nil
}

func (a KubernetesRoute) Kind() work.ActionKind {
	if a.spec.Ref.ID == (ID{}) {
		return 0
	}
	return work.ActionApplyRoute
}

func (a KubernetesRoute) Resource() ResourceRef { return a.spec.Ref }

func (a KubernetesRoute) Spec() KubernetesRouteSpec { return a.spec }

func (a KubernetesRouteSpec) valid() bool {
	backend := a.Placement != (ID{}) && validKubernetesPortName(a.PortName)
	if a.Remove {
		backend = a.Placement == (ID{}) && a.PortName == ""
	}
	return ValidResource(a.Ref) && backend && ValidKubernetesHostname(a.Hostname) &&
		a.Namespace != "" && a.Parent.Name != "" && a.Parent.Namespace != "" && a.Parent.Listener != ""
}

type KubernetesRetirementSpec struct {
	Ref          ResourceRef
	RevisionID   ID
	DrainTimeout time.Duration
}

type KubernetesRetirement struct {
	spec KubernetesRetirementSpec
}

func NewKubernetesRetirement(spec KubernetesRetirementSpec) (KubernetesRetirement, error) {
	if !spec.valid() {
		return KubernetesRetirement{}, errcode.RUN002
	}
	return KubernetesRetirement{spec: spec}, nil
}

func (a KubernetesRetirement) Kind() work.ActionKind {
	if a.spec.Ref.ID == (ID{}) {
		return 0
	}
	return work.ActionRetireRevision
}

func (a KubernetesRetirement) Resource() ResourceRef { return a.spec.Ref }

func (a KubernetesRetirement) Spec() KubernetesRetirementSpec { return a.spec }

func (a KubernetesRetirementSpec) valid() bool {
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
