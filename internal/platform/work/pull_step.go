package work

// Private Prepare attempts use disjoint physical step pairs. The first range
// preserves the step numbers of existing rollouts.
const (
	DockerPullStepBase  = 1 << 29
	DockerPullRoundSize = 800
	DockerPullStepLimit = DockerPullStepBase + 2*DockerPullRoundSize
)

func DockerPullSteps(logical StepNumber, retry bool) (delivery, ensure StepNumber) {
	base := DockerPullStepBase + logical/4*2
	if retry {
		base += DockerPullRoundSize
	}
	return base, base + 1
}

func DockerPullStep(step StepNumber) (logical StepNumber, delivery, ok bool) {
	if step < DockerPullStepBase || step >= DockerPullStepLimit {
		return step, false, false
	}
	offset := (step - DockerPullStepBase) % DockerPullRoundSize
	return offset / 2 * 4, offset%2 == 0, true
}

func DockerPullRetry(step StepNumber) bool {
	return step >= DockerPullStepBase+DockerPullRoundSize && step < DockerPullStepLimit
}
