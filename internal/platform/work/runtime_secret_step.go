package work

// Runtime deliveries use an auxiliary range, so the rollout and private pull
// keep their existing EnsureRevision step numbers.
const (
	DockerSecretStepBase  = 1 << 30
	DockerSecretStride    = 512
	DockerSecretLayouts   = 2048
	DockerSecretRoundSize = 3 * DockerSecretLayouts * DockerSecretStride
	DockerSecretRounds    = 128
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
	if step < DockerSecretStepBase || step >= DockerSecretStepBase+DockerSecretRounds*DockerSecretRoundSize {
		return 0, 0, false
	}
	position := (step - DockerSecretStepBase) % DockerSecretRoundSize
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

// NextDockerSecretStep gives a new effect identity to a previously settled
// delivery. The journal can still replay the old receipt without reopening it.
func NextDockerSecretStep(step StepNumber) (StepNumber, bool) {
	if _, _, ok := ParseDockerSecretStep(step); !ok || step >= DockerSecretStepBase+(DockerSecretRounds-1)*DockerSecretRoundSize {
		return 0, false
	}
	return step + DockerSecretRoundSize, true
}
