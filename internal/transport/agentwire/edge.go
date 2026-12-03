package agentwire

import (
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

type WorkReceiptProof = workcodec.WorkReceiptProof

const (
	EdgeRouteCapability = workcodec.EdgeRouteCapability
)

func EdgeRouteRequirement() ActionRequirement { return workcodec.EdgeRouteRequirement() }
func BindEdgeRoute(w *SignedEnvelope) (runtime.VerifiedEnvelope, error) {
	return workcodec.BindEdgeRoute(w)
}
func DecodeWorkReceiptProof(raw []byte) (WorkReceiptProof, error) {
	return workcodec.DecodeWorkReceiptProof(raw)
}
