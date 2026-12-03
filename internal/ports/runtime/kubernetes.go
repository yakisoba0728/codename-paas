package runtime

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"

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

	repositoryName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+$`)
)

type KubernetesObservation struct {
	Capabilities CapabilitySet
}

type KubernetesPlacement struct {
	Repository      string
	Port            uint16
	Replicas        int32
	Hostname        ApprovedHostname
	FixedNode       string
	ExclusiveVolume bool
	SingleWriter    bool
}

type KubernetesRevision struct {
	Ref        ResourceRef
	RevisionID ID
	Repository string
	Digest     Digest
	Port       uint16
	Replicas   int32
}

func (a KubernetesRevision) Kind() work.ActionKind { return work.ActionEnsureRevision }
func (a KubernetesRevision) Resource() ResourceRef { return a.Ref }

func (a KubernetesRevision) Valid() bool {
	return validResource(a.Ref) && a.RevisionID != (ID{}) && a.Digest != (Digest{}) &&
		len(a.Repository) <= 255 && repositoryName.MatchString(a.Repository) && a.Port > 0 && a.Replicas > 0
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
	return validResource(a.Ref) && a.Port > 0 && ValidKubernetesHostname(a.Hostname) &&
		(a.Profile == ProfileGateway || a.Profile == ProfileIngress)
}

func validResource(ref ResourceRef) bool {
	return ref.ID != (ID{}) && ref.Generation > 0 && ref.Fence > 0
}

var hostnameLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidKubernetesHostname(host ApprovedHostname) bool {
	if _, err := netip.ParseAddr(string(host)); err == nil {
		return false
	}
	labels := strings.Split(string(host), ".")
	if len(host) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !hostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}
