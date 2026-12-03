package contract_test

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
)

const specPath = "../../api/openapi/openapi.yaml"

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" {
		t.Fatalf("OpenAPI version = %s", doc.OpenAPI)
	}
	return doc
}

func TestOpenAPI(t *testing.T) {
	doc := loadSpec(t)
	if err := doc.Validate(t.Context(), openapi3.EnableExamplesValidation()); err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, path := range doc.Paths.Map() {
		for _, op := range path.Operations() {
			checkOperationSchemas(t, doc, op)
			for _, response := range op.Responses.Map() {
				media := response.Value.Content["application/x-ndjson"]
				if media == nil {
					continue
				}
				schema := recordSchema(t, doc, op.OperationID, media)
				if text, ok := media.Example.(string); ok {
					records += validateRecords(t, doc, schema, text)
				}
			}
		}
	}
	if records == 0 {
		t.Fatal("no NDJSON example records validated")
	}
}

func recordSchema(t *testing.T, doc *openapi3.T, operation string, media *openapi3.MediaType) *openapi3.Schema {
	t.Helper()
	schemaRef, _ := media.Extensions["x-codename-record-schema"].(map[string]any)
	ref, _ := schemaRef["$ref"].(string)
	name, ok := strings.CutPrefix(ref, "#/components/schemas/")
	if !ok || doc.Components.Schemas[name] == nil {
		t.Fatalf("%s: invalid NDJSON record schema %q", operation, ref)
	}
	return doc.Components.Schemas[name].Value
}

func validateRecords(t *testing.T, doc *openapi3.T, schema *openapi3.Schema, text string) int {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Fatal("NDJSON example ends with an incomplete record")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for _, line := range lines {
		if err := doc.ValidateSchemaJSON(schema, readJSON(t, strings.NewReader(line)), openapi3.EnableJSONSchema2020()); err != nil {
			t.Fatal(err)
		}
	}
	return len(lines)
}

func TestOperationPhaseSchema(t *testing.T) {
	doc := loadSpec(t)
	phase := doc.Components.Schemas["OperationStatus"].Value
	for _, test := range []struct {
		name   string
		phase  model.OperationPhase
		reason model.OperationReason
		extra  bool
		valid  bool
	}{
		{name: "held", phase: model.OperationHeld, reason: model.ReasonCPHistoryRegressed, valid: true},
		{name: "held needs reason", phase: model.OperationHeld},
		{name: "cancelled ai disabled", phase: model.OperationCancelled, reason: model.ReasonAIDisabled, valid: true},
		{name: "cancelled with unrelated reason", phase: model.OperationCancelled, reason: model.ReasonPolicyChanged},
		{name: "unknown phase", phase: "Canceled"},
		{name: "partially applied", phase: model.OperationPartiallyApplied, valid: true},
		{name: "unknown property", phase: model.OperationSucceeded, extra: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := map[string]any{"phase": string(test.phase), "observedGeneration": 1, "conditions": []any{}}
			if test.reason != "" {
				value["reason"] = string(test.reason)
			}
			if test.extra {
				value["extra"] = true
			}
			if err := doc.ValidateSchemaJSON(phase, value, openapi3.EnableJSONSchema2020()); (err == nil) != test.valid {
				t.Fatalf("schema validity mismatch: %v", err)
			}
			if !test.extra {
				change := model.PhaseChange{Phase: test.phase, Reason: test.reason}
				if err := change.Validate(); (err == nil) != test.valid {
					t.Fatalf("model validity mismatch: %v", err)
				}
			}
		})
	}
}

func TestIR0A01GeneratedOperations(t *testing.T) {
	var expected []struct {
		ID string `json:"operationId"`
	}
	if err := json.NewDecoder(openFile(t, "testdata/catalog.json")).Decode(&expected); err != nil {
		t.Fatal(err)
	}
	methods := make(map[string]bool, len(expected))
	for _, op := range expected {
		methods[strings.ToUpper(op.ID[:1])+op.ID[1:]] = true
	}
	checkGeneratedInterface(t, methods, reflect.TypeFor[server.StrictServerInterface](), false)
	checkGeneratedInterface(t, methods, reflect.TypeFor[server.ServerInterface](), false)
	checkGeneratedInterface(t, methods, reflect.TypeFor[client.ClientInterface](), true)
}

func checkGeneratedInterface(t *testing.T, methods map[string]bool, iface reflect.Type, bodyVariants bool) {
	t.Helper()
	for name := range methods {
		if _, found := iface.MethodByName(name); !found {
			t.Errorf("%s missing %s", iface.Name(), name)
		}
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		if methods[name] || bodyVariants && methods[strings.TrimSuffix(name, "WithBody")] {
			continue
		}
		t.Errorf("%s has unexpected %s", iface.Name(), name)
	}
}

func TestIR0A01UnexposedStrictResponse(t *testing.T) {
	req := httptest.NewRequestWithContext(t.Context(), "GET", "/api/v1/access", nil)
	rec := httptest.NewRecorder()
	server.Handler(server.NewStrictHandler(server.UnexposedStrictServer{}, nil)).ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("got %d %s (%s)", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	document := loadSpec(t)
	body := readJSON(t, bytes.NewReader(rec.Body.Bytes()))
	if err := document.ValidateSchemaJSON(document.Components.Schemas["Problem"].Value, body); err != nil {
		t.Fatal(err)
	}
	if code := body.(map[string]any)["code"]; code != "E-RES-001" {
		t.Fatalf("code = %s", code)
	}
	problem := body.(map[string]any)
	if problem["type"] != "https://docs.codename.example/problems/E-RES-001" ||
		problem["instance"] != "urn:uuid:"+problem["requestId"].(string) ||
		rec.Header().Get("X-Request-ID") != problem["requestId"] {
		t.Fatalf("inconsistent problem identity: %v", problem)
	}
}

//go:embed testdata/*.json testdata/architecture-error-codes.txt
var fixtures embed.FS

func openFile(t *testing.T, path string) io.Reader {
	t.Helper()
	file, err := fixtures.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

func readJSON(t *testing.T, r io.Reader) any {
	t.Helper()
	var value any
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatalf("unexpected trailing JSON: %v", err)
	}
	return value
}
