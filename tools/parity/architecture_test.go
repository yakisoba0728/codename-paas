package main

import (
	"strings"
	"testing"
)

const architectureSample = "#### A.9.1 작업표\n" +
	"| `org list` ↔ `org_list` | A.9 | F-APP-001 → `listOrg` · `GET /organizations` · `read`. · toolset `config + read` | Alpha(v0.1), 웹 v0.2 | D-061 | 등록 |\n"

func TestArchitectureDetectsUnmatchedOperationsAndToolsets(t *testing.T) {
	op := Operation{
		ID: "listOrg", Method: "GET", Path: "/api/v1/organizations", Risk: "read", Stability: "alpha",
		Features: []string{"F-APP-001"}, CLI: CLI{Command: "org list"},
		MCP: MCP{Exposure: "tool", Name: "org_list", Toolset: []string{"read", "config"}},
	}
	check := func(catalog Catalog, table, features string) error {
		return checkArchitecture(catalog, strings.NewReader(table), strings.NewReader(features))
	}
	const known = "F-APP-001\n"
	if err := check(Catalog{op}, architectureSample, known); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		catalog               Catalog
		table, features, want string
	}{
		{nil, architectureSample, known, "operation absent from OpenAPI"},
		{Catalog{op}, "#### A.9.1 작업표\n", known, "absent from A.9.1"},
		{Catalog{op}, architectureSample, "F-APP-002\n", "absent from PRD"},
		{Catalog{op}, strings.Replace(architectureSample, "config + read", "routes + read", 1), known, "surface differs"},
		{Catalog{op}, strings.Replace(architectureSample, "v0.1", "v0.2", 1), known, "surface differs"},
	} {
		if err := check(test.catalog, test.table, test.features); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("got %v, want %q", err, test.want)
		}
	}
}
