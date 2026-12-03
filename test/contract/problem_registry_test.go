package contract_test

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/getkin/kin-openapi/openapi3"
)

var (
	_ string = client.StreamCursorGone{}.Code
	_ int    = client.StreamCursorGone{}.Status
	_ string = server.StreamCursorGone{}.Code
	_ int    = server.StreamCursorGone{}.Status
)

func TestArchitectureErrorRegistry(t *testing.T) {
	rows := bufio.NewScanner(openFile(t, "testdata/architecture-error-codes.txt"))
	count := 0
	for rows.Scan() {
		if strings.HasPrefix(rows.Text(), "#") {
			continue
		}
		fields := strings.Fields(rows.Text())
		if len(fields) != 3 {
			t.Fatalf("invalid A.9.3 mapping: %q", rows.Text())
		}
		status, err := strconv.Atoi(fields[1])
		if err != nil && fields[1] != "로컬" {
			t.Fatalf("invalid A.9.3 HTTP status: %q", fields[1])
		}
		exit, err := strconv.Atoi(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		entry, ok := errcode.Lookup(errcode.Code(fields[0]))
		if !ok || entry.HTTPStatus != status || entry.CLIExit != exit {
			t.Errorf("%s: got HTTP %d, CLI %d, want HTTP %d, CLI %d", fields[0], entry.HTTPStatus, entry.CLIExit, status, exit)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no A.9.3 codes checked")
	}
}

func checkOperationSchemas(t *testing.T, doc *openapi3.T, op *openapi3.Operation) {
	t.Helper()
	if op.RequestBody != nil {
		checkContentSchemas(t, op.OperationID+" request", op.RequestBody.Value.Content)
	}
	for status, response := range op.Responses.Map() {
		content := response.Value.Content
		checkContentSchemas(t, op.OperationID+" response "+status, content)
		switch {
		case status == "410" && (op.OperationID == "getAppLogs" || op.OperationID == "streamOperation"):
			checkStreamCursorGone(t, doc, op.OperationID, response)
		case status == "default" || strings.HasPrefix(status, "4") || strings.HasPrefix(status, "5"):
			checkProblemResponse(t, op.OperationID, status, content["application/problem+json"])
		}
	}
}

func checkContentSchemas(t *testing.T, where string, content openapi3.Content) {
	t.Helper()
	for name, media := range content {
		if media == nil || (media.Schema == nil || media.Schema.Value == nil) && name != "application/x-ndjson" {
			t.Errorf("%s: %s has no OpenAPI schema", where, name)
		}
	}
}

func checkProblemResponse(t *testing.T, operation, status string, media *openapi3.MediaType) {
	t.Helper()
	if media == nil || media.Schema == nil || media.Schema.Ref != "#/components/schemas/Problem" {
		t.Errorf("%s: %s does not use the registered Problem schema", operation, status)
		return
	}
	for name, example := range media.Examples {
		if example == nil || example.Value == nil {
			t.Errorf("%s: %s Problem example %s is empty", operation, status, name)
			continue
		}
		value, _ := example.Value.Value.(map[string]any)
		code, _ := value["code"].(string)
		entry, ok := errcode.Lookup(errcode.Code(code))
		httpStatus := strconv.Itoa(entry.HTTPStatus)
		if !ok || entry.HTTPStatus == 0 || status != "default" && httpStatus != status ||
			fmt.Sprint(value["status"]) != httpStatus || value["retryable"] != entry.Retryable {
			t.Errorf("%s: %s Problem example %s disagrees with error registry (%s)", operation, status, name, code)
		}
	}
}

func checkStreamCursorGone(t *testing.T, doc *openapi3.T, operation string, response *openapi3.ResponseRef) {
	t.Helper()
	if response.Ref != "#/components/responses/StreamCursorGone" {
		t.Fatalf("%s: 410 response = %q, want StreamCursorGone", operation, response.Ref)
	}
	media := response.Value.Content["application/problem+json"]
	if media == nil || media.Schema == nil || media.Schema.Value == nil {
		t.Fatalf("%s: StreamCursorGone has no Problem JSON schema", operation)
	}
	for _, test := range []struct {
		name   string
		code   errcode.Code
		status int
		cursor string
		valid  bool
	}{
		{name: "expired cursor", code: errcode.STREAM001, status: 410, cursor: "cursor_end", valid: true},
		{name: "plan expired", code: errcode.PLAN002, status: 410},
		{name: "cursor missing", code: errcode.STREAM001, status: 410},
		{name: "wrong status", code: errcode.STREAM001, status: 400, cursor: "cursor_end"},
		{name: "invalid cursor", code: errcode.STREAM001, status: 410, cursor: "bad cursor"},
	} {
		t.Run(operation+"/"+test.name, func(t *testing.T) {
			body := map[string]any{
				"type":  "https://docs.codename.example/problems/" + string(test.code),
				"title": "Request failed", "detail": "Cursor expired",
				"status": test.status, "code": string(test.code), "retryable": false,
				"instance":  "urn:uuid:00000000-0000-4000-8000-000000000001",
				"requestId": "00000000-0000-4000-8000-000000000001",
			}
			if test.cursor != "" {
				body["firstAvailableCursor"] = test.cursor
			}
			err := doc.ValidateSchemaJSON(media.Schema.Value, body, openapi3.EnableJSONSchema2020())
			if (err == nil) != test.valid {
				t.Fatalf("schema validity mismatch: %v", err)
			}
		})
	}
}
