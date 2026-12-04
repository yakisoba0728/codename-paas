package bootstrap

import (
	"crypto/ed25519"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestPrivatePullRetryRequiresResolvedPreviousWork(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	evidence := postgres.ManagedStepEvidence{
		Project: restartEvidenceID(2), Environment: restartEvidenceID(3), Resource: restartEvidenceID(4),
		Service: restartEvidenceID(5), Placement: restartEvidenceID(6), Revision: restartEvidenceID(7),
		Target: restartEvidenceID(8), Agent: restartEvidenceID(9), Application: restartEvidenceID(13),
		Enrollment: 1, Fence: 2,
		Lease: ports.LeaseFence{Key: ports.StepKey{OrganizationID: restartEvidenceID(10), TrustGeneration: 1}},
	}
	report := previousRestartReceipt(t, restartEvidenceID(1), evidence, private)
	same := postgres.ImagePullStage{Phase: "Completed", Fresh: true, Session: restartEvidenceID(12), Proof: report}
	changed := same
	changed.Session = restartEvidenceID(14)
	expired := same
	expired.Fresh, expired.Expired = false, true
	for _, test := range []struct {
		name                string
		delivered, consumed postgres.ImagePullStage
		retry               bool
		want                privatePullDecision
	}{
		{name: "same session consumes its own delivery", delivered: same, want: pullEnsure},
		{name: "new session needs a new delivery", delivered: changed, want: pullRetry},
		{name: "expired delivery needs a new delivery", delivered: expired, want: pullRetry},
		{name: "new session cannot duplicate an unresolved ensure", delivered: changed,
			consumed: postgres.ImagePullStage{Phase: "pending"}, want: pullEnsure},
		{name: "unknown delivery is held", delivered: postgres.ImagePullStage{Phase: "ResultUnknown"}, want: pullUnknown},
		{name: "rejected ensure can retry once", delivered: same,
			consumed: postgres.ImagePullStage{Phase: "Rejected", Code: "E-RUN-002"}, want: pullRetry},
		{name: "a failed retry cannot open another pair", retry: true, delivered: changed, want: pullFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nextPrivatePull(test.delivered, test.consumed, test.retry); got != test.want {
				t.Fatalf("private pull decision = %v, want %v", got, test.want)
			}
		})
	}
}

func TestPrivatePullRetryStepsRetainTheLogicalPlacement(t *testing.T) {
	const logical = work.StepNumber(396)
	for _, retry := range []bool{false, true} {
		deliver, ensure := work.DockerPullSteps(logical, retry)
		for _, step := range []work.StepNumber{deliver, ensure} {
			found, delivery, paired := work.DockerPullStep(step)
			if !paired || found != logical || delivery != (step == deliver) || work.DockerPullRetry(step) != retry {
				t.Fatalf("incorrect stage for physical step %d", step)
			}
		}
	}
}
