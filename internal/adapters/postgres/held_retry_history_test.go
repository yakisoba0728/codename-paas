package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestHeldRetryReviewsLatestAttemptDespiteEarlierRejection(t *testing.T) {
	op := model.OperationID(work.ID{1})
	early := heldIntentEvidence{Step: 2, Attempt: 1, Quiescent: true, Class: "confirmed", Rejected: true}
	late := heldIntentEvidence{Step: 2, Attempt: 2, Quiescent: true, CurrentIdentity: true, Class: "unknown",
		Action: "ApplyRoute", WorkDigest: work.Digest{2}, Agent: work.ID{2}, Target: work.ID{3}, Trust: 1, Enrollment: 2}
	for _, tc := range []struct {
		name        string
		mutate      func([]heldIntentEvidence)
		retry, stop bool
	}{
		{"accepted", func([]heldIntentEvidence) {}, true, false},
		{"unaccepted", func(e []heldIntentEvidence) { e[1].Class = "unaccepted" }, true, true},
		{"earlier_completion", func(e []heldIntentEvidence) { e[0].Rejected = false }, false, false},
		{"latest_completion", func(e []heldIntentEvidence) { e[1].Class = "confirmed" }, false, true},
		{"latest_identity_changed", func(e []heldIntentEvidence) { e[1].Class, e[1].CurrentIdentity = "fenced", false }, false, true},
		{"all_rejected", func(e []heldIntentEvidence) { e[1].Class, e[1].Rejected = "confirmed", true }, false, true},
		{"latest_rejected", func(e []heldIntentEvidence) {
			e[0], e[1] = late, early
			e[0].Attempt, e[1].Attempt, e[1].CurrentIdentity = 1, 2, true
			e[1].Action = late.Action
		}, true, false},
		{"latest_rejected_identity_changed", func(e []heldIntentEvidence) {
			e[0], e[1] = late, early
			e[0].Attempt, e[1].Attempt = 1, 2
			e[1].Action = late.Action
		}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := []heldIntentEvidence{early, late}
			tc.mutate(evidence)
			for _, choice := range []deploy.Resolution{deploy.Retry, deploy.Skip, deploy.Rollback} {
				hold, err := reviewHeldIntents(op, evidence, choice)
				allowed := tc.stop
				if choice == deploy.Retry {
					allowed = tc.retry
				}
				if !allowed {
					wantError(t, err, errcode.REQ006)
					continue
				}
				requireOK(t, err)
				if choice == deploy.Retry && hold.Retry.Attempt != 2 {
					t.Fatalf("retry bound attempt %d, want 2", hold.Retry.Attempt)
				}
			}
		})
	}
}
