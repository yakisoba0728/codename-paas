package work

import "testing"

func TestDockerPullStepRoundTripAcrossMixedPlacements(t *testing.T) {
	seen := make(map[StepNumber]bool)
	for _, logical := range []StepNumber{0, 4, 6, 8, 10, 12, 14, 594} {
		for _, retry := range []bool{false, true} {
			delivery, ensure := DockerPullSteps(logical, retry)
			for offset, physical := range []StepNumber{delivery, ensure} {
				got, isDelivery, ok := DockerPullStep(physical)
				if seen[physical] || !ok || got != logical || isDelivery != (offset == 0) || DockerPullRetry(physical) != retry {
					t.Fatalf("logical %d, retry %t, physical %d decoded to %d (delivery=%t valid=%t)", logical, retry, physical, got, isDelivery, ok)
				}
				seen[physical] = true
			}
		}
	}
	first, _ := DockerPullSteps(4, false)
	retry, _ := DockerPullSteps(4, true)
	if first != DockerPullStepBase+2 || retry != DockerPullStepBase+DockerPullRoundSize+2 {
		t.Fatalf("historical private Prepare steps changed: %d, %d", first, retry)
	}
}
