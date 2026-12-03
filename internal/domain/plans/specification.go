package plans

import "encoding/json"

type Specification struct {
	Documents          []SpecificationDocument `json:"documents"`
	BaseGenerations    map[string]int64        `json:"baseGenerations"`
	RequiredSecretKeys []string                `json:"requiredSecretKeys,omitempty"`
}

type SpecificationDocument struct {
	Kind string          `json:"kind"`
	Name string          `json:"name"`
	Spec json.RawMessage `json:"spec"`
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
