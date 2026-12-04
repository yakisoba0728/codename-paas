package supply

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRunBuildRetryDelayIsFiveMinutesForTemporaryReceipts(t *testing.T) {
	for _, test := range []struct {
		action work.ActionKind
		phase  string
		code   errcode.Code
		retry  bool
	}{
		{work.ActionRunBuild, "Rejected", errcode.RUN002, true},
		{work.ActionRunBuild, "Completed", errcode.RUN002, true},
		{work.ActionRunBuild, "Completed", errcode.RUN001, false},
		{work.ActionRunBuild, "Completed", errcode.BUILD001, false},
		{work.ActionRunBuild, "Completed", errcode.BUILD002, false},
		{work.ActionRunBuild, "ResultUnknown", errcode.RUN002, false},
		{work.ActionRunBuild, "Accepted", errcode.RUN002, false},
		{work.ActionEnsureRevision, "Completed", errcode.RUN002, false},
	} {
		delay, retry := RunBuildRetryDelay(test.action, test.phase, string(test.code))
		want := time.Duration(0)
		if test.retry {
			want = 5 * time.Minute
		}
		if delay != want || retry != test.retry {
			t.Errorf("%+v: delay=%v retry=%t", test, delay, retry)
		}
	}
}
