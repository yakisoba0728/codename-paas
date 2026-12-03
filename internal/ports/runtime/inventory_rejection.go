package runtime

import "github.com/codename-dev/codename/internal/platform/errcode"

type InventoryRejectionReason uint8

const (
	InventoryInvalidObservation InventoryRejectionReason = iota + 1
	InventoryObservationTime
	InventoryInboxLimit
	InventoryWorkerAuthority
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
	default:
		return ""
	}
}

type InventoryRejection struct {
	Agent  ID
	Reason InventoryRejectionReason
}

func (r InventoryRejection) Error() string { return errcode.AGENT003.Error() }
func (r InventoryRejection) Unwrap() error { return errcode.AGENT003 }
