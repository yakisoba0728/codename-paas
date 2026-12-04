package work

// A private Docker Prepare uses two positive physical steps. The rollout retains its logical step.
const (
	DockerPullStepBase  = 1 << 29
	DockerPullStepLimit = DockerPullStepBase + 800
)

func DockerPullSteps(logical StepNumber) (delivery, ensure StepNumber) {
	base := DockerPullStepBase + logical/4*2
	return base, base + 1
}

func DockerPullStep(step StepNumber) (logical StepNumber, delivery, ok bool) {
	if step < DockerPullStepBase || step >= DockerPullStepLimit {
		return step, false, false
	}
	offset := step - DockerPullStepBase
	return offset / 2 * 4, offset%2 == 0, true
}
