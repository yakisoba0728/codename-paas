package work

// Runtime deliveries use an auxiliary range, so the rollout and private pull
// keep their existing EnsureRevision step numbers.
const (
	DockerSecretStepBase = 1 << 30
	DockerSecretStride   = 512
	DockerSecretLayouts  = 2048
)

func DockerSecretStep(ensure StepNumber, index int) (StepNumber, bool) {
	logical, delivery, private := DockerPullStep(ensure)
	if delivery || logical >= DockerSecretLayouts || index < 0 || index >= MaxRuntimeSecrets {
		return 0, false
	}
	layout := logical
	if private {
		layout += DockerSecretLayouts
		if DockerPullRetry(ensure) {
			layout += DockerSecretLayouts
		}
	}
	return DockerSecretStepBase + layout*DockerSecretStride + StepNumber(index), true
}

func ParseDockerSecretStep(step StepNumber) (ensure StepNumber, index int, ok bool) {
	if step < DockerSecretStepBase || step >= DockerSecretStepBase+3*DockerSecretLayouts*DockerSecretStride {
		return 0, 0, false
	}
	position := step - DockerSecretStepBase
	layout, index := position/DockerSecretStride, int(position%DockerSecretStride)
	if index >= MaxRuntimeSecrets {
		return 0, 0, false
	}
	ensure = layout % DockerSecretLayouts
	if layout >= DockerSecretLayouts {
		_, ensure = DockerPullSteps(ensure, layout >= 2*DockerSecretLayouts)
	}
	return ensure, index, true
}
