package mcp

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	bodyKey      = "body"
	jsonMedia    = "application/json"
	problemMedia = "application/problem+json"
)

func (doc document) inputSchema(op operation, inherited []object) (*jsonschema.Resolved, error) {
	properties, required := object{}, map[string]bool{}
	for _, raw := range slices.Concat(inherited, op.Parameters) {
		param := doc.follow(raw)
		name, _ := param["name"].(string)
		if name == "" {
			return nil, errInvalidSpec
		}
		if !toolParameter(op.ID, name, param["in"]) {
			continue
		}
		schema, err := doc.parameterSchema(op.ID, name, param["schema"])
		if err != nil {
			return nil, err
		}
		properties[name], required[name] = schema, param["required"] == true
	}
	if op.Body != nil && op.ID != "applyChangePlan" {
		body := doc.follow(op.Body)
		schema := doc.bodySchema(op.ID, body)
		if schema == nil {
			return nil, errInvalidSpec
		}
		properties[bodyKey], required[bodyKey] = schema, body["required"] == true
	}
	keys := []string{}
	for _, key := range slices.Sorted(maps.Keys(required)) {
		if required[key] {
			keys = append(keys, key)
		}
	}
	return doc.compile(object{"type": "object", "additionalProperties": false, "properties": properties, "required": keys})
}

func toolParameter(operation, name string, location any) bool {
	switch location {
	case "path":
		return true
	case "query":
		return name != "scope" && (operation != "getAppLogs" || name != "follow")
	case "header":
		return name == "Idempotency-Key" || name == "If-Match"
	default:
		return false
	}
}

func (doc document) parameterSchema(operation, name string, value any) (object, error) {
	schema, ok := value.(object)
	if !ok {
		return nil, errInvalidSpec
	}
	if operation == "getAppLogs" && name == "limit" {
		schema = maps.Clone(doc.follow(schema))
		if schema == nil {
			return nil, errInvalidSpec
		}
		schema["default"], schema["maximum"] = defaultLogLimit, maxLogLimit
	}
	return schema, nil
}

func (doc document) bodySchema(operation string, body object) object {
	schema := mediaSchema(body, jsonMedia)
	if operation != "planEnvironmentCreate" {
		return schema
	}
	schema = maps.Clone(doc.follow(schema))
	if schema == nil {
		return nil
	}
	properties, _ := schema["properties"].(object)
	properties = maps.Clone(properties)
	delete(properties, "protected")
	schema["properties"] = properties
	return schema
}

func (doc document) outputSchema(op operation) (int, *jsonschema.Resolved, error) {
	var code int
	var output object
	for status, response := range op.Responses {
		n, err := strconv.Atoi(status)
		if err != nil || n < 200 || n >= 300 {
			continue
		}
		if code != 0 {
			return 0, nil, errInvalidSpec
		}
		code, output = n, mediaSchema(doc.follow(response), jsonMedia)
	}
	resolved, err := doc.compile(output)
	if err == nil && resolved.Schema().Type != "object" {
		return 0, nil, errInvalidSpec
	}
	return code, resolved, err
}

func mediaSchema(container object, media string) object {
	content, _ := container["content"].(object)
	entry, _ := content[media].(object)
	schema, _ := entry["schema"].(object)
	return schema
}

func (doc document) follow(node object) object {
	ref, exists := node["$ref"]
	if !exists {
		return node
	}
	value, ok := ref.(string)
	if !ok {
		return nil
	}
	component, ok := strings.CutPrefix(value, "#/components/")
	group, key, split := strings.Cut(component, "/")
	if !ok || !split {
		return nil
	}
	return doc.Components[group][key]
}

func (doc document) expand(value any, depth int) (any, error) {
	if depth > 64 {
		return nil, errInvalidSpec
	}
	switch node := value.(type) {
	case object:
		if _, hasRef := node["$ref"]; hasRef {
			return doc.expandReference(node, depth)
		}
		out := make(object, len(node))
		for key, child := range node {
			expanded, err := doc.expand(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[key] = expanded
		}
		return out, nil
	case []any:
		out := make([]any, len(node))
		for i, child := range node {
			expanded, err := doc.expand(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = expanded
		}
		return out, nil
	default:
		return value, nil
	}
}

func (doc document) expandReference(node object, depth int) (any, error) {
	target := doc.follow(node)
	if target == nil {
		return nil, errInvalidSpec
	}
	if len(node) == 1 {
		return doc.expand(target, depth+1)
	}
	node = maps.Clone(node)
	delete(node, "$ref")
	return doc.expand(object{"allOf": []any{target, node}}, depth+1)
}
