package plans

import (
	"strings"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

// LocalConfiguration completes with its tenant transaction. Its handlers
// change desired configuration and perform no external effects.
func LocalConfiguration(action model.Action) bool {
	switch string(action) {
	case "planNotificationSet", "planSpecApply", "planImportBundle":
		return true
	default:
		return false
	}
}

// EdgeConfiguration includes both transactional configuration and work scheduled from that configuration.
func EdgeConfiguration(action model.Action) bool {
	switch string(action) {
	case "planProviderAccountConnect", "planNotificationTest", "planRouteSet", "planRouteDelete", "planTunnelConnect", "planTunnelRotate", "planTunnelDelete":
		return true
	default:
		return LocalConfiguration(action)
	}
}

func changePlanSteps(action model.Action, changes []ChangeUnit, tailnet bool) work.StepNumber {
	if tailnet || !LocalConfiguration(action) {
		return 1
	}
	var steps work.StepNumber
	if action == "planSpecApply" || action == "planImportBundle" {
		for _, change := range changes {
			if strings.HasPrefix(string(change.Transition), "Route/") {
				steps++
			}
		}
	}
	return steps
}
