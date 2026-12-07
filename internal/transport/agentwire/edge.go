package agentwire

import (
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type WorkReceiptProof = workcodec.WorkReceiptProof

const (
	EdgeRouteCapability = workcodec.EdgeRouteCapability
	EdgeRole            = workcodec.EdgeRole
)

const HeldRetryEdgeVersion = workcodec.HeldRetryEdgeVersion

func EdgeRouteRequirement() ActionRequirement { return workcodec.EdgeRouteRequirement() }
func BindEdgeRoute(w *SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	return workcodec.BindEdgeRoute(w)
}
func DecodeWorkReceiptProof(raw []byte) (WorkReceiptProof, error) {
	return workcodec.DecodeWorkReceiptProof(raw)
}

func ConnectorRequirement() ActionRequirement { return workcodec.TunnelConnectorRequirement() }

const ConnectorCapability = workcodec.TunnelConnectorCapability

func BindTunnelConnector(w *SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	return workcodec.BindTunnelConnector(w)
}

func EncodeTunnelConnector(tunnel, group, remote, secret, version, session work.ID, key work.Digest, sealed []byte, retire bool) ([]byte, error) {
	return workcodec.EncodeTunnelConnector(tunnel, group, remote, secret, version, session, key, sealed, retire)
}

func TunnelTokenBinding(key work.WorkKey, agent, secret, version work.ID, enrollment work.Generation, deliveryKey work.Digest) ([]byte, error) {
	return workcodec.TunnelTokenBinding(key, agent, secret, version, enrollment, deliveryKey)
}

func AllowsRouteTransitionInput(envelope *SignedEnvelope, capabilities []string) bool {
	return workcodec.AllowsRouteTransitionInput(envelope, capabilities)
}

const (
	EdgeRouteBindingCapability        = workcodec.EdgeRouteBindingCapability
	KubernetesGatewayRouteCapability  = workcodec.KubernetesGatewayRouteCapability
	RouteServingCertificateCapability = workcodec.RouteServingCertificateCapability
)

func HeldRetryRequirement(action work.ActionKind) (workcodec.ActionRequirement, bool) {
	return workcodec.HeldRetryRequirement(action)
}
