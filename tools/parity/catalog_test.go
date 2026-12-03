package main

import (
	"bytes"
	"strings"
	"testing"
)

const fixture = `
paths:
  /api/v1/example:
    get:
      operationId: listExample
      x-stability: alpha
      x-codename-policy: example:read
      x-codename-risk: read
      x-codename-feature-ids: [F-TEST-001]
      x-codename-cli:
        command: example list
      x-codename-mcp:
        exposure: tool
        name: example_list
        toolset: [read]
`

func TestInvalidSpecMappings(t *testing.T) {
	for _, test := range []struct{ from, to, want string }{
		{"operationId: listExample", "operationId: ''", "operation ID"},
		{"command: example list", "aliases: [list]", "CLI command"},
		{"name: example_list", "name: Example_List", "MCP tool name"},
		{"toolset: [read]", "toolset: [deploy]", "MCP tool name"},
		{"exposure: tool", "exposure: deferred", "exclusive reason"},
	} {
		t.Run(test.from+" -> "+test.to, func(t *testing.T) {
			_, err := ReadOpenAPI(strings.NewReader(strings.Replace(fixture, test.from, test.to, 1)))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

func TestIR0A01CompareReportsBothDirectionsAndMappingDifferences(t *testing.T) {
	spec, err := ReadOpenAPI(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	changed := spec[0]
	changed.CLI.Command = "example show"
	changed.MCP.Name = "example_show"
	extra := changed
	extra.ID = "extra"
	if err := Compare(spec, Catalog{changed, extra}); err == nil ||
		!strings.Contains(err.Error(), "CLI mapping differs") ||
		!strings.Contains(err.Error(), "MCP mapping differs") ||
		!strings.Contains(err.Error(), "extra: absent from OpenAPI") {
		t.Fatalf("incomplete difference: %v", err)
	}
	if err := Compare(spec, Catalog{extra}); err == nil || !strings.Contains(err.Error(), "listExample: missing") {
		t.Fatalf("missing entry was accepted: %v", err)
	}
}

func TestBlueprintTable(t *testing.T) {
	catalog, err := ReadOpenAPI(strings.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	const row = "| `listExample` | `GET /example` | `example list` | example_list | read | `read` | F-TEST-001 |"
	if err := checkBlueprint(catalog, strings.NewReader(row)); err != nil {
		t.Fatal(err)
	}
	err = checkBlueprint(catalog, bytes.NewBufferString(strings.ReplaceAll(row, "listExample", "extra")))
	if err == nil || !strings.Contains(err.Error(), "extra: blueprint operation absent") ||
		!strings.Contains(err.Error(), "listExample: absent from blueprint") {
		t.Fatalf("did not detect both missing rows: %v", err)
	}
}
