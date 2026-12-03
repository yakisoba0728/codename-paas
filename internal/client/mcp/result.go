package mcp

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
)

const untrustedTextBudget = 16 << 10

var (
	redactor            = redact.New()
	codenameCredentials = regexp.MustCompile(`\bcdn_(?:ai|cf|et|st)_[A-Za-z0-9_-]+`)
)

func redactText(text string, maxBytes int) string {
	text = redactor.Text(text, maxAPIResponse)
	return redactor.Text(codenameCredentials.ReplaceAllString(text, redact.Mask), maxBytes)
}

func decodeObject(raw []byte) object {
	if !jsontext.Value(raw).IsValid() {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value object
	if decoder.Decode(&value) != nil {
		return nil
	}
	return value
}

// Validate with Go numeric types while keeping exact JSON numbers in returned data.
func schemaValue(value any, valid *bool) any {
	switch node := value.(type) {
	case json.Number:
		if n, err := node.Int64(); err == nil {
			return n
		}
		n, err := node.Float64()
		if err != nil {
			*valid = false
		}
		return n
	case object:
		fields := make(object, len(node))
		for key, child := range node {
			fields[key] = schemaValue(child, valid)
		}
		return fields
	case []any:
		items := make([]any, len(node))
		for i, child := range node {
			items[i] = schemaValue(child, valid)
		}
		return items
	default:
		return value
	}
}

func validSchema(schema *jsonschema.Resolved, value any) bool {
	valid := true
	normalized := schemaValue(value, &valid)
	return valid && schema.Validate(normalized) == nil
}

func (t tool) result(response apiResponse, args object, problem *jsonschema.Resolved) (*mcpsdk.CallToolResult, error) {
	payload := decodeObject(response.body)
	if payload == nil {
		return nil, internalError()
	}
	switch {
	case response.status == t.status && response.media == jsonMedia:
		if !validSchema(t.output, payload) || !sanitize(payload) {
			return nil, internalError()
		}
		if t.ID == "getAppLogs" {
			limitLogPage(payload, args)
		}
		limit := t.textLimit
		if limit == 0 {
			limit = untrustedTextBudget
		}
		budget := textBudget{remaining: limit}
		if budget.project(payload) && t.ID == "getAppLogs" {
			payload["truncated"] = true
		}
		if !validSchema(t.output, payload) {
			return nil, internalError()
		}
		return &mcpsdk.CallToolResult{StructuredContent: payload}, nil
	case response.status >= 400 && response.media == problemMedia:
		return problemResult(payload, response.status, problem)
	default:
		return nil, internalError()
	}
}

// sanitize strips terminal and control text and masks credentials in every returned string.
// A key that would change is rejected rather than renamed.
func sanitize(node any) bool {
	switch value := node.(type) {
	case object:
		for key, child := range value {
			if redactText(key, maxAPIResponse) != key {
				return false
			}
			if text, ok := child.(string); ok {
				value[key] = redactText(text, maxAPIResponse)
			} else if !sanitize(child) {
				return false
			}
		}
	case []any:
		for i, child := range value {
			if text, ok := child.(string); ok {
				value[i] = redactText(text, maxAPIResponse)
			} else if !sanitize(child) {
				return false
			}
		}
	}
	return true
}

func problemResult(payload object, status int, schema *jsonschema.Resolved) (*mcpsdk.CallToolResult, error) {
	if payload["status"] != json.Number(strconv.Itoa(status)) || !validSchema(schema, payload) || !sanitize(payload) {
		return nil, internalError()
	}
	// Masking can lengthen the prose fields; clip them to the contract, then revalidate everything.
	for _, key := range []string{"title", "detail"} {
		if property := schema.Schema().Properties[key]; property != nil && property.MaxLength != nil {
			payload[key] = clipRunes(payload[key].(string), *property.MaxLength)
		}
	}
	if !validSchema(schema, payload) {
		return nil, internalError()
	}
	result := &mcpsdk.CallToolResult{StructuredContent: payload, IsError: true}
	if payload["code"] == string(errcode.AUTH003) {
		result.Content = []mcpsdk.Content{&mcpsdk.TextContent{
			Text: "동작별 MFA가 필요합니다. 사람용 CLI에서 `codename auth reauth`로 인증한 뒤 검토한 계획을 적용하세요.",
		}}
	}
	return result, nil
}

func clipRunes(text string, limit int) string {
	for i := range text {
		if limit == 0 {
			return text[:i]
		}
		limit--
	}
	return text
}

type textBudget struct {
	remaining int
}

func (budget *textBudget) project(value any) (truncated bool) {
	switch node := value.(type) {
	case object:
		if isUntrusted(node) {
			return budget.projectBlock(node)
		}
		for _, key := range slices.Sorted(maps.Keys(node)) {
			truncated = budget.project(node[key]) || truncated
		}
	case []any:
		for _, child := range node {
			truncated = budget.project(child) || truncated
		}
	}
	return truncated
}

func isUntrusted(node object) bool {
	_, hasSource := node["source"].(string)
	_, hasText := node["text"].(string)
	_, hasTruncated := node["truncated"].(bool)
	return node["untrusted"] == true && hasSource && hasText && hasTruncated
}

// projectBlock only spends the budget: sanitize already cleaned the text, and the server's source label stays.
func (budget *textBudget) projectBlock(node object) bool {
	text := node["text"].(string)
	end := min(len(text), budget.remaining)
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	budget.remaining -= end
	truncated := node["truncated"] == true || end < len(text)
	node["text"], node["truncated"] = text[:end], truncated
	return truncated
}
