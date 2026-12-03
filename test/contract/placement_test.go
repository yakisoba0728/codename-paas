package contract_test

import (
	"slices"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

const placementNodeID = "00000000-0000-4000-8000-000000000001"

func TestPlacementSlotExplanationSchema(t *testing.T) {
	doc := loadSpec(t)
	schema := doc.Components.Schemas["PlacementExplanation"].Value
	if got := schema.Properties["slots"].Value.Items.Ref; got != "#/components/schemas/PlacementSlotExplanation" {
		t.Errorf("slots refer to %s, want PlacementSlotExplanation", got)
	}
	for _, tc := range []struct {
		name, action string
		order        int
		from, valid  bool
	}{
		{"keep at zero", "keep", 0, false, true},
		{"move with source", "move", 1, true, true},
		{"move without source", "move", 1, false, false},
		{"replace with source", "replace", 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := placementExample("docker", "decided")
			slot := map[string]any{"slot": 1, "order": tc.order, "action": tc.action, "targetRef": placementNodeID}
			if tc.from {
				slot["fromTargetRef"] = "00000000-0000-4000-8000-000000000002"
			}
			value["slots"] = []any{slot}
			assertPlacementValid(t, doc, value, tc.valid)
		})
	}
}

func TestPlacementDelegationSchema(t *testing.T) {
	doc := loadSpec(t)
	for _, tc := range []struct {
		name, selector string
		nodes          int
		eligible       bool
		reasons        []any
		valid          bool
	}{
		{"flat constraints at node limit", "flat", 500, true, []any{}, true},
		{"wrapped constraints", "wrapped", 0, true, nil, false},
		{"over node limit", "empty", 501, true, []any{}, false},
		{"eligible with a reason", "empty", 1, true, []any{"labels-mismatch"}, false},
		{"ineligible with no reasons", "empty", 1, false, []any{}, false},
		{"ineligible with a reason", "empty", 1, false, []any{"labels-mismatch"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := placementExample("kubernetes", "delegated")
			constraints := map[string]any{}
			switch tc.selector {
			case "flat":
				constraints["kubernetes.io/os"] = "linux"
			case "wrapped":
				constraints["nodeSelector"] = map[string]any{"kubernetes.io/os": "linux"}
			}
			node := map[string]any{"name": "node-a", "targetRef": placementNodeID, "eligible": tc.eligible, "reasons": tc.reasons}
			value["delegation"] = map[string]any{
				"constraints": constraints, "eligibleNodeCount": 0, "nodes": slices.Repeat([]any{node}, tc.nodes),
			}
			assertPlacementValid(t, doc, value, tc.valid)
		})
	}
}

func TestPlacementExplanationDecisionSchema(t *testing.T) {
	doc := loadSpec(t)
	for _, tc := range []struct {
		name, runtime, decision, field string
		fieldValue                     any
		valid                          bool
	}{
		{"docker requires slots", "docker", "decided", "", nil, false},
		{"kubernetes excludes slots", "kubernetes", "delegated", "slots", []any{}, false},
		{"unsupported requires reason", "swarm", "unsupported", "", nil, false},
		{"unsupported with reason", "swarm", "unsupported", "unsupportedReason", "runtime-unsupported", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := placementExample(tc.runtime, tc.decision)
			if tc.decision == "delegated" {
				value["delegation"] = map[string]any{"constraints": map[string]any{}, "eligibleNodeCount": 0}
			}
			if tc.field != "" {
				value[tc.field] = tc.fieldValue
			}
			assertPlacementValid(t, doc, value, tc.valid)
		})
	}
}

func placementExample(runtime, decision string) map[string]any {
	return map[string]any{
		"runtime": runtime, "decision": decision, "basisGeneration": 1,
		"candidates": []any{}, "desired": 1, "available": 0,
	}
}

func assertPlacementValid(t *testing.T, doc *openapi3.T, value map[string]any, valid bool) {
	t.Helper()
	schema := doc.Components.Schemas["PlacementExplanation"].Value
	err := doc.ValidateSchemaJSON(schema, value, openapi3.EnableJSONSchema2020())
	if (err == nil) != valid {
		t.Fatalf("schema validation = %v, want valid=%t", err, valid)
	}
}
