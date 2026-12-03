package runtime

import "github.com/codename-dev/codename/internal/platform/errcode"

type InventoryRejectionReason uint8

const (
	InventoryInvalidObservation InventoryRejectionReason = iota + 1
	InventoryObservationTime
	InventoryInboxLimit
	InventoryWorkerAuthority
	InventoryMalformedFrame
	InventoryWorkerSignature
	InventoryWorkerTarget
	InventoryWorkerGeneration
	InventoryWorkerCertificate
)

func (r InventoryRejectionReason) String() string {
	switch r {
	case InventoryInvalidObservation:
		return "invalid-observation"
	case InventoryObservationTime:
		return "observation-time"
	case InventoryInboxLimit:
		return "inbox-frame-limit"
	case InventoryWorkerAuthority:
		return "worker-authority"
	case InventoryMalformedFrame:
		return "malformed-frame"
	case InventoryWorkerSignature:
		return "worker-signature"
	case InventoryWorkerTarget:
		return "worker-target"
	case InventoryWorkerGeneration:
		return "worker-generation"
	case InventoryWorkerCertificate:
		return "worker-certificate"
	default:
		return ""
	}
}

func (r InventoryRejectionReason) GatewayAllowed() bool {
	return r >= InventoryInvalidObservation && r <= InventoryInboxLimit
}

type InventoryRejection struct {
	Agent      ID
	Reason     InventoryRejectionReason
	Suppressed uint32
	Gateway    bool
}

func (r InventoryRejection) Error() string { return errcode.AGENT003.Error() }
func (r InventoryRejection) Unwrap() error { return errcode.AGENT003 }
