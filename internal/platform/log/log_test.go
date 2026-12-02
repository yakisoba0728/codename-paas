package log

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/test/fixtures"
)

func TestSecurity_LogRedaction(t *testing.T) {
	const requestID = "10000000-0000-4000-8000-000000000000"
	for name, input := range map[string]string{
		"exact":         fixtures.Canary,
		"terminal":      "\x1b[31m" + fixtures.Canary + "\x1b[0m",
		"control":       "bear\x00er " + fixtures.Canary,
		"authorization": "Authorization: Basic " + fixtures.Canary,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			logger := New(&out, slog.LevelInfo, redact.New(fixtures.Canary))
			logger.Write(t.Context(), slog.LevelDebug, "disabled", Fields{})
			logger.Write(t.Context(), slog.LevelError, input, Fields{
				RequestID: requestID, OperationID: fixtures.Canary, TargetID: requestID,
				Component: "runner", Phase: input, ErrorCode: errcode.PROVIDER002,
			})
			line := out.String()
			if strings.Contains(line, fixtures.Canary) || strings.Contains(line, "disabled") || strings.Contains(line, "operation_id") {
				t.Fatalf("unexpected log fields: %s", line)
			}
			var event map[string]string
			if err := json.Unmarshal(out.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{
				"msg": redact.Mask, "phase": redact.Mask, "component": "runner",
				"error_code": string(errcode.PROVIDER002), "request_id": requestID, "target_id": requestID,
			} {
				if got := event[key]; got != want {
					t.Errorf("got %s=%q, want %q", key, got, want)
				}
			}
		})
	}
}
