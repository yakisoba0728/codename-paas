package work

// Private Prepare attempts use disjoint physical step pairs. The first range
// preserves the step numbers of existing rollouts.
const (
	DockerPullStepBase   = 1 << 29
	DockerPullRoundSize  = 800
	DockerPullLayoutSize = 2 * DockerPullRoundSize
	DockerPullStepLimit  = DockerPullStepBase + 2*DockerPullLayoutSize
)

func DockerPullSteps(logical StepNumber, retry bool) (delivery, ensure StepNumber) {
	// A preceding Kubernetes placement adds six logical steps. Keep the
	// historical numbers for multiples of four and reserve a second band for 4n+2.
	base := DockerPullStepBase + logical%4/2*DockerPullLayoutSize + logical/4*2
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
	return offset/2*4 + position/DockerPullLayoutSize*2, offset%2 == 0, true
}

func DockerPullRetry(step StepNumber) bool {
	return step >= DockerPullStepBase && step < DockerPullStepLimit &&
		(step-DockerPullStepBase)%DockerPullLayoutSize >= DockerPullRoundSize
}
