package bootstrap

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestRunBuildRetryPacesVerifiedReceipts(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		phase   string
		step    work.StepNumber
		attempt uint32
	}{
		{phase: "Rejected", step: work.BuildStepStart, attempt: 2},
		{phase: "Completed", step: work.NextBuildStep(work.BuildStepStart), attempt: 1},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			failed := postgres.BuildTerminal{Step: work.BuildStepStart, Phase: tc.phase, Code: string(errcode.RUN002), Attempt: 1, Verified: now}
			_, _, err := nextBuildRound(failed, now)
			var retry buildDelay
			if !errors.As(err, &retry) || retry.RetryAfter() != 5*time.Minute || errcode.Of(err) != errcode.RUN002 {
				t.Fatalf("verified receipt must wait five minutes: %v", err)
			}
			next, _, err := nextBuildRound(failed, now.Add(5*time.Minute))
			if err != nil || next.step != tc.step || next.batch != tc.attempt {
				t.Fatalf("retry after five minutes = %#v, %v", next, err)
			}
			failed.Code = string(errcode.RUN001)
			if _, _, err := nextBuildRound(failed, now); !errors.Is(err, errcode.RUN001) {
				t.Fatalf("permanent build failure = %v", err)
			}
		})
	}
}
