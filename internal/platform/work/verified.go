package work

import (
	"errors"
	"time"
)

func ValidResource(ref ResourceRef) bool {
	return ref.ID != (ID{}) && ref.Generation > 0 && ref.Fence > 0
}

type VerifiedEnvelope struct {
	key    WorkKey
	target TargetRef
	action TypedAction
	digest Digest
}

// BindVerifiedEnvelope is for the verifier after checking signature, authority and freshness.
func BindVerifiedEnvelope(key WorkKey, target TargetRef, action TypedAction, digest Digest) (VerifiedEnvelope, error) {
	if key.InstallationID == (ID{}) || key.OrganizationID == (ID{}) || key.OperationID == (ID{}) ||
		target.AgentID == (ID{}) || key.TargetID == (ID{}) || key.TargetID != target.TargetID ||
		action == nil || digest == (Digest{}) {
		return VerifiedEnvelope{}, errors.New("incomplete verified work binding")
	}
	return VerifiedEnvelope{key: key, target: target, action: action, digest: digest}, nil
}

func (v VerifiedEnvelope) Key() WorkKey        { return v.key }
func (v VerifiedEnvelope) Target() TargetRef   { return v.target }
func (v VerifiedEnvelope) Action() TypedAction { return v.action }
func (v VerifiedEnvelope) Digest() Digest      { return v.digest }

type TunnelConnectorObservation struct {
	ID      ID
	Current bool
}

type RouteIntent struct {
	Resource ResourceRef
	Group    ID `json:",omitzero"`
	Hostname ApprovedHostname
	Backends []ApprovedEndpoint
}

type EdgeRouteAction struct {
	Intent             RouteIntent
	Remove             bool
	Profile            string
	ExpectedTransition Digest
}

func (r EdgeRouteAction) Kind() ActionKind         { return ActionApplyRoute }
func (r EdgeRouteAction) Resource() ResourceRef    { return r.Intent.Resource }
func (r EdgeRouteAction) RouteRemoval() bool       { return r.Remove }
func (r EdgeRouteAction) RouteIntent() RouteIntent { return r.Intent }

type ApprovedEndpoint struct {
	Host    string
	Port    uint16
	Health  BackendHealth
	Binding RouteBackendBinding `json:",omitzero"`
}

type RouteBackendBinding struct {
	ID, Revision, Placement, Target ID
}

type ProbeKind uint8

const (
	ProbeHTTP ProbeKind = iota + 1
	ProbeTCP
)

// BackendHealth is bound to the approved endpoint. Its zero value selects weak HTTP readiness.
type BackendHealth struct {
	Kind       ProbeKind
	Path       string
	Port       uint16
	SuccessMin uint16
	SuccessMax uint16
	Timeout    time.Duration
	Interval   time.Duration
	Weak       bool
}

func (h BackendHealth) IsWeak() bool { return h.Weak || h == (BackendHealth{}) }

type ApprovedHostname string
