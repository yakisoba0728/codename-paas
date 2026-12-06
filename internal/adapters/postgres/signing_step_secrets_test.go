package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

// stepOwners records which slot Prepare owns each physical step.
type stepOwners map[work.StepNumber]work.StepNumber

func (owners stepOwners) claim(t *testing.T, step, prepare work.StepNumber) {
	t.Helper()
	if owner, taken := owners[step]; taken {
		t.Fatalf("step %d of slot Prepare %d is also used by Prepare %d", step, prepare, owner)
	}
	owners[step] = prepare
}

// claimDeliveries checks the secret deliveries of one ensure step of a slot.
func (owners stepOwners) claimDeliveries(t *testing.T, ensure, prepare work.StepNumber) {
	t.Helper()
	for _, index := range []int{0, 1, work.MaxRuntimeSecrets - 1} {
		step, ok := work.DockerSecretStep(ensure, index)
		if !ok {
			t.Fatalf("slot Prepare %d has no delivery step %d", prepare, index)
		}
		owners.claim(t, step, prepare)
		if stage, delivery := dockerSigningStage(step); !delivery || stage != ensure {
			t.Fatalf("delivery %d of ensure %d signs as stage %d", step, ensure, stage)
		}
		if group, grouped := dockerSigningGroup(step); !grouped || group != prepare {
			t.Fatalf("delivery %d of slot Prepare %d locks logical step %d", step, prepare, group)
		}
	}
}

// Runtime secret deliveries and private pulls of a replicated placement derive
// their steps from each slot's own Prepare step. Every delivery maps back to
// its slot's Prepare, so it takes that slot's binding and logical step lock,
// and no two slots share a physical step.
func TestReplicaSecretDeliveriesFollowTheirSlot(t *testing.T) {
	owners := stepOwners{}
	for slot := work.StepNumber(0); slot < maxInitialDockerReplicas; slot++ {
		prepare := 4 * slot
		for phase := work.StepNumber(0); phase < 4; phase++ {
			owners.claim(t, prepare+phase, prepare)
		}
		ensures := []work.StepNumber{prepare}
		for _, retry := range []bool{false, true} {
			delivery, ensure := work.DockerPullSteps(prepare, retry)
			owners.claim(t, delivery, prepare)
			owners.claim(t, ensure, prepare)
			ensures = append(ensures, ensure)
		}
		for _, ensure := range ensures {
			owners.claimDeliveries(t, ensure, prepare)
		}
	}
}
