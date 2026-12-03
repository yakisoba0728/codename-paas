package agentwire

import (
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/workcodec"
)

type (
	SealingKeyRotationRequest = agentv1.SealingKeyRotationRequest
	SealingKeyRotation        = agentv1.SealingKeyRotation
	SealingKeyRotationResult  = agentv1.SealingKeyRotationResult
	SealingKeyChallenge       = agentv1.SealingKeyChallenge
)

type SealMode = workcodec.SealMode

const (
	SealEnroll = workcodec.SealEnroll
	SealReturn = workcodec.SealReturn
	SealRotate = workcodec.SealRotate
)
