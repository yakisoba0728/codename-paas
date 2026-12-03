package ports

import (
	"context"
	"encoding/json"

	"github.com/codename-dev/codename/internal/platform/work"
)

// SpecRouteWork identifies one route document in a consumed specification plan.
// Desired is the approved declaration. Execution must resolve the canonical
// target and recheck authorization under its own lease before applying it.
type SpecRouteWork struct {
	Notice                            DispatchNotice
	PlanID                            ID
	PlanDigest                        Digest
	RouteID, ProjectID, EnvironmentID ID
	Generation                        work.Generation
	Desired                           json.RawMessage
}

type SpecRouteExecutor func(context.Context, SpecRouteWork) error
