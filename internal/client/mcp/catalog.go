package mcp

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

type object = map[string]any

type document struct {
	OpenAPI    string                                `json:"openapi"`
	Paths      map[string]map[string]json.RawMessage `json:"paths"`
	Components map[string]map[string]object          `json:"components"`
}

type operation struct {
	ID      string `json:"operationId"`
	Summary string
	Risk    string `json:"x-codename-risk"`
	MCP     struct {
		Exposure string
		Name     string
		Toolset  []string
	} `json:"x-codename-mcp"`
	Parameters []object
	Body       object `json:"requestBody"`
	Responses  map[string]object
}

type tool struct {
	operation
	input, output *jsonschema.Resolved
	status        int
	textLimit     int
	call          invoke
}

var (
	methods        = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	knownSets      = []string{"read", "deploy", "config", "routes", "servers", "backups"}
	risks          = []string{"read", "safe", "change", "sensitive", "destructive"}
	toolName       = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	errInvalidSpec = errors.New("invalid MCP OpenAPI contract")
)

func loadCatalog(spec io.Reader, sets []string) ([]tool, *jsonschema.Resolved, error) {
	if len(sets) == 0 {
		sets = []string{"read", "deploy"}
	}
	for _, set := range sets {
		if !slices.Contains(knownSets, set) {
			return nil, nil, errors.New("unknown MCP toolset")
		}
	}
	doc, err := readDocument(spec)
	if err != nil {
		return nil, nil, err
	}
	tools, err := doc.catalog(sets)
	if err != nil {
		return nil, nil, err
	}
	problem, err := doc.compile(doc.Components["schemas"]["Problem"])
	return tools, problem, err
}

func readDocument(spec io.Reader) (document, error) {
	const maxSpec = 2 << 20
	var doc document
	if spec == nil {
		return doc, errInvalidSpec
	}
	data, err := io.ReadAll(io.LimitReader(spec, maxSpec+1))
	if err != nil || len(data) > maxSpec || jsonv2.Unmarshal(data, &doc) != nil ||
		!strings.HasPrefix(doc.OpenAPI, "3.1.") || len(doc.Paths) == 0 {
		return doc, errInvalidSpec
	}
	return doc, nil
}

func (doc document) catalog(sets []string) ([]tool, error) {
	var tools []tool
	names, ids := map[string]bool{}, map[string]bool{}
	for _, item := range doc.Paths {
		operations, params, err := pathOperations(item)
		if err != nil {
			return nil, err
		}
		for _, op := range operations {
			if err := register(op, names, ids); err != nil {
				return nil, err
			}
			if !op.enabled(sets) {
				continue
			}
			t, err := doc.project(op, params)
			if err != nil {
				return nil, err
			}
			tools = append(tools, t)
		}
	}
	if len(ids) != len(bindings) {
		return nil, errInvalidSpec
	}
	return tools, nil
}

func pathOperations(item map[string]json.RawMessage) ([]operation, []object, error) {
	var operations []operation
	for method, node := range item {
		if !slices.Contains(methods, method) {
			continue
		}
		var op operation
		if json.Unmarshal(node, &op) != nil {
			return nil, nil, errInvalidSpec
		}
		if op.MCP.Exposure == "tool" {
			operations = append(operations, op)
		}
	}
	params, err := pathParameters(item)
	return operations, params, err
}

func pathParameters(item map[string]json.RawMessage) ([]object, error) {
	var parameters []object
	if node, ok := item["parameters"]; ok && json.Unmarshal(node, &parameters) != nil {
		return nil, errInvalidSpec
	}
	return parameters, nil
}

func register(op operation, names, ids map[string]bool) error {
	if !toolName.MatchString(op.MCP.Name) || bindings[op.ID] == nil ||
		len(op.MCP.Toolset) == 0 || !slices.Contains(risks, op.Risk) ||
		slices.Contains(op.MCP.Toolset, "read") != (op.Risk == "read") ||
		names[op.MCP.Name] || ids[op.ID] {
		return errInvalidSpec
	}
	for _, set := range op.MCP.Toolset {
		if !slices.Contains(knownSets, set) {
			return errInvalidSpec
		}
	}
	names[op.MCP.Name], ids[op.ID] = true, true
	return nil
}

// D-063 4: until SEC-REQ-030 passes, the alpha registers read tools only, whatever the delegation.
func (op operation) enabled(sets []string) bool {
	return op.Risk == "read" && slices.ContainsFunc(op.MCP.Toolset, func(set string) bool {
		return slices.Contains(sets, set)
	})
}

func (doc document) project(op operation, inherited []object) (tool, error) {
	input, err := doc.inputSchema(op, inherited)
	if err != nil {
		return tool{}, fmt.Errorf("%s input schema invalid", op.ID)
	}
	status, output, err := doc.outputSchema(op)
	if err != nil {
		return tool{}, fmt.Errorf("%s output schema invalid", op.ID)
	}
	return tool{operation: op, input: input, output: output, status: status, call: bindings[op.ID]}, nil
}

func (doc document) compile(raw object) (*jsonschema.Resolved, error) {
	if len(raw) == 0 {
		return nil, errInvalidSpec
	}
	expanded, err := doc.expand(raw, 0)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(expanded)
	if err != nil {
		return nil, errInvalidSpec
	}
	var schema jsonschema.Schema
	if json.Unmarshal(data, &schema) != nil {
		return nil, errInvalidSpec
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, errInvalidSpec
	}
	return resolved, nil
}
