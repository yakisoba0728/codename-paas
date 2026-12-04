package work

// Private Prepare attempts use disjoint physical step pairs. The first range
// preserves the step numbers of existing rollouts.
const (
	DockerPullStepBase   = 1 << 29
	DockerPullRoundSize  = 800
	DockerPullLayoutSize = 2 * DockerPullRoundSize
	DockerPullStepLimit  = DockerPullStepBase + 4*DockerPullLayoutSize
)

func DockerPullSteps(logical StepNumber, retry bool) (delivery, ensure StepNumber) {
	// Keep the existing bands for even deployment steps. A Kubernetes
	// restart can also put a Docker Prepare at an odd offset.
	layout := logical%4/2 + logical%2*2
	base := DockerPullStepBase + layout*DockerPullLayoutSize + logical/4*2
	if retry {
		base += DockerPullRoundSize
	}
	return base, base + 1
}

func DockerPullStep(step StepNumber) (logical StepNumber, delivery, ok bool) {
	if step < DockerPullStepBase || step >= DockerPullStepLimit {
		return step, false, false
	}
	position := step - DockerPullStepBase
	offset := position % DockerPullRoundSize
	layout := position / DockerPullLayoutSize
	return offset/2*4 + layout%2*2 + layout/2, offset%2 == 0, true
}

func DockerPullRetry(step StepNumber) bool {
	return step >= DockerPullStepBase && step < DockerPullStepLimit &&
		(step-DockerPullStepBase)%DockerPullLayoutSize >= DockerPullRoundSize
}
