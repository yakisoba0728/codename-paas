package plans

import (
	"encoding/json"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Specification struct {
	Documents          []SpecificationDocument `json:"documents"`
	BaseGenerations    map[string]int64        `json:"baseGenerations"`
	RequiredSecretKeys []string                `json:"requiredSecretKeys,omitempty"`
}

type SpecificationDocument struct {
	Kind string          `json:"kind"`
	Name string          `json:"name"`
	Spec json.RawMessage `json:"spec"`
	// Registry is the account an application's image was matched to when the plan was made.
	Registry work.ID               `json:"registry,omitzero"`
	Git      *ports.SpecGitBinding `json:"git,omitempty"`
}

func (d SpecificationDocument) Key() string {
	if d.Kind == "SecretRef" {
		var spec struct{ Key string }
		if json.Unmarshal(d.Spec, &spec) == nil && spec.Key != "" {
			return d.Kind + "/" + spec.Key
		}
	}
	return d.Kind + "/" + d.Name
}

func EqualSpecification(left, right json.RawMessage) (bool, error) {
	before, err := canonicalObject(left)
	if err != nil {
		return false, err
	}
	after, err := canonicalObject(right)
	if err != nil {
		return false, err
	}
	return string(before) == string(after), nil
}
