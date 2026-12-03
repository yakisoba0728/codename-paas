package mcp

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPlacementExplainProjectsReviewedSlots(t *testing.T) {
	tools, problem, err := loadCatalog(bytes.NewReader(testSpec(t)), []string{"servers"})
	if err != nil {
		t.Fatal(err)
	}
	const response = `{
		"runtime":"docker","basisGeneration":5,"decision":"decided","desired":1,"available":1,
		"candidates":[{"targetRef":"00000000-0000-4000-8000-000000000001","eligible":true,
			"reasons":["capacity-unverified"],"reservation":{"cpu":"1"}}],
		"slots":[{"slot":1,"targetRef":"00000000-0000-4000-8000-000000000001","action":"move","order":1,
			"fromTargetRef":"00000000-0000-4000-8000-000000000002"}]
	}`
	for _, tool := range tools {
		if tool.ID != "explainPlacement" {
			continue
		}
		result, err := tool.result(apiResponse{status: 200, media: jsonMedia, body: []byte(response)}, nil, problem)
		if err != nil || result.IsError {
			t.Fatalf("placement result rejected: %v", err)
		}
		got, err := json.Marshal(result.StructuredContent)
		want, wantErr := json.Marshal(decodeObject([]byte(response)))
		if err != nil || wantErr != nil || !bytes.Equal(got, want) {
			t.Fatalf("placement MCP output = %s, want %s", got, want)
		}
		return
	}
	t.Fatal("placement_explain is missing")
}
