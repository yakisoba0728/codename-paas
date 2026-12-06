package runtime

import (
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

// DockerSecretValue is a borrowed value keyed by the exact signed reference.
type DockerSecretValue struct {
	Ref   work.RuntimeSecret
	Value secretvalue.Value
}
