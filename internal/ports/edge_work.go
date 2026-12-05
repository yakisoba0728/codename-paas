package ports

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/codename-dev/codename/internal/platform/work"
	"net/netip"
	"time"
)

type EdgeWorkBinding struct {
	Installation, Organization, Project, Environment, Operation work.ID
	Route, Group, Target, Agent                                 work.ID
	Generation, Policy, Trust, Enrollment                       work.Generation
	Step                                                        work.StepNumber
	Fence                                                       work.ResourceFence
	Profile, Host                                               string
	Remove                                                      bool
	// Kubernetes marks a Gateway profile route for the group's cluster
	// connector (role cluster-connector, cluster target).
	Kubernetes bool
}

type RouteCompletion struct {
	Organization ID
	Operation    OperationID
	Route        ID
	PlanDigest   Digest
	Generation   work.Generation
	Trust        work.Generation
}

// RouteWaitRelease names an operation whose route change no executor took.
type RouteWaitRelease struct {
	Organization ID
	Operation    OperationID
}

// RouteExecutionInput is written into immutable typed_input.routeExecution by the API.
type RouteExecutionInput struct {
	Generation     work.Generation `json:"generation"`
	CanonicalInput []byte          `json:"canonicalInput"`
}

type RouteDNSRecord struct {
	RemoteRef ProviderRecordRef `json:"remoteRef,omitempty"`
	Type      string            `json:"type"`
	Value     string            `json:"value"`
	Proxy     bool              `json:"proxy"`
	TTL       uint32            `json:"ttl"`
}

// RouteNetworkInput is written into typed_input.routeTransition or routeCleanup.
type RouteNetworkInput struct {
	Generation  work.Generation  `json:"generation"`
	Zone        string           `json:"zone,omitempty"`
	PreviousTTL uint32           `json:"previousTTL,omitempty"`
	Before      []RouteDNSRecord `json:"before,omitempty"`
	After       []RouteDNSRecord `json:"after,omitempty"`
	Credential  SecretVersionRef `json:"credential,omitzero"`
	PathWork    RoutePathWork    `json:"pathWork,omitzero"`
	TunnelWork  RouteTunnelWork  `json:"tunnelWork,omitzero"`
}

// RoutePathWork binds each signed agent effect before the provider transition starts.
type RoutePathWork struct {
	Prepare []byte `json:"prepare,omitempty"`
	Retire  []byte `json:"retire,omitempty"`
	Discard []byte `json:"discard,omitempty"`
}

type RouteTunnelWork struct {
	Origin  netip.AddrPort `json:"origin,omitzero"`
	HTTP01  netip.AddrPort `json:"http01,omitzero"`
	Version uint64         `json:"version"`
}

type RouteNetworkWork struct {
	Completion                  RouteCompletion
	Project, Environment, Group ID
	Host, From, To              string
	Managed, Delete, DNSOnly    bool
	Account, Tunnel, NextTunnel ID
	ProviderAccount             string
	RemoteTunnel, NextRemote    ProviderTunnelRef
	Input                       RouteNetworkInput
}

func (w RouteNetworkWork) Digest() (Digest, error) {
	canonical, err := json.Marshal(w)
	if err != nil {
		return Digest{}, err
	}
	return sha256.Sum256(canonical), nil
}

type RouteNetworkProgress struct {
	Sequence uint64           `json:"sequence"`
	Phase    string           `json:"phase"`
	VerifyBy time.Time        `json:"verifyBy,omitzero"`
	RetireAt time.Time        `json:"retireAt,omitzero"`
	Records  []RouteDNSRecord `json:"records,omitempty"`
}

type RouteReportSessionRequest struct {
	Organization ID
	Session      AgentSessionRef
}

type RouteReportSession struct {
	Ref       AgentSessionRef
	Target    ID
	KeyID     string
	Challenge Digest
	PublicKey []byte
}
