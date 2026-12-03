package plans

import "github.com/codename-dev/codename/internal/model"

// LocalConfiguration completes with its tenant transaction. Its handlers
// change desired configuration and perform no external effects.
func LocalConfiguration(action model.Action) bool {
	switch string(action) {
	case "planNotificationSet", "planProviderAccountConnect", "planSpecApply", "planImportBundle":
		return true
	default:
		return false
	}
}

// EdgeConfiguration includes both transactional configuration and work scheduled from that configuration.
func EdgeConfiguration(action model.Action) bool {
	return LocalConfiguration(action) || action == "planNotificationTest"
}
