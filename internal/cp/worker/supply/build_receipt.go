package supply

import (
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// RunBuildRetryDelay classifies a receipt after it has been tied to an
// authorized action. A completed attempt requires a new step. Neither phase counts as a user failure.
func RunBuildRetryDelay(action work.ActionKind, phase, code string) (time.Duration, bool) {
	if action == work.ActionRunBuild && code == string(errcode.RUN002) && (phase == "Rejected" || phase == "Completed") {
		return work.BuildRetryDelay, true
	}
	return 0, false
}
