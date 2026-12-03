package work

import (
	"crypto/sha256"
	"time"
)

const (
	BuildStepStart             = 1 << 20
	buildRoundSize  StepNumber = 1 << 16
	buildBatchSize  StepNumber = 512
	MaxBuildAttempt uint32     = uint32(buildRoundSize/buildBatchSize) - 1
)

func BuildDeliveryStep(build StepNumber, attempt uint32, index int) (StepNumber, bool) {
	if build < BuildStepStart || (build-BuildStepStart)%buildRoundSize != 0 ||
		attempt == 0 || attempt > MaxBuildAttempt || index < 0 || index >= int(buildBatchSize) {
		return 0, false
	}
	return build + StepNumber(attempt)*buildBatchSize + StepNumber(index), true
}

func BuildStepPosition(step StepNumber) (build StepNumber, attempt uint32, index int, ok bool) {
	if step < BuildStepStart {
		return 0, 0, 0, false
	}
	offset := (step - BuildStepStart) % buildRoundSize
	return step - offset, uint32(offset / buildBatchSize), int(offset % buildBatchSize), offset == 0 || offset >= buildBatchSize
}

func NextBuildStep(build StepNumber) StepNumber { return build + buildRoundSize }

func BuildArtifactID(org, operation, plan ID) ID {
	preimage := append([]byte("codename/runbuild/artifact/v1\x00"), org[:]...)
	preimage = append(preimage, operation[:]...)
	preimage = append(preimage, plan[:]...)
	digest := sha256.Sum256(preimage)
	result := ID(digest[:16])
	result[6] = result[6]&0x0f | 0x80
	result[8] = result[8]&0x3f | 0x80
	return result
}

func PreviousBuildStep(build StepNumber) StepNumber { return build - buildRoundSize }

const (
	BuildCredentialTTL = 120 * time.Second
	BuildRetryDelay    = 5 * time.Minute
)
