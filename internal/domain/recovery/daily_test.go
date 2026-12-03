package recovery_test

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
)

func TestDailyPolicyUsesIndependentVerifiedCheckpoint(t *testing.T) {
	policy := recovery.BackupPolicy{}
	_, missing, err := policy.Due(now, time.Time{})
	requireError(t, err, recovery.ErrCheckpointDestination)
	if !missing {
		t.Fatal("missing DR evidence was not reported")
	}
	policy.Evaluation = true
	due, missing, err := policy.Due(now, time.Time{})
	must(t, err)
	if !due || !missing {
		t.Fatal("evaluation policy did not schedule backup with the DR evidence flag")
	}

	policy = recovery.BackupPolicy{CheckpointConfigured: true, CheckpointVerified: true}
	_, _, err = policy.Due(now, time.Time{})
	requireError(t, err, recovery.ErrSharedDestination)
	policy.CheckpointSeparate = true
	for _, elapsed := range []time.Duration{23 * time.Hour, recovery.BackupInterval} {
		due, missing, err = policy.Due(now, now.Add(-elapsed))
		must(t, err)
		if due != (elapsed >= recovery.BackupInterval) || missing {
			t.Fatalf("daily policy at %s: due=%v missing=%v", elapsed, due, missing)
		}
	}
}
