package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestDestructiveConfirmationUsesPlanName(t *testing.T) {
	var output bytes.Buffer
	s := &session{Options: Options{CanPrompt: true, Getenv: func(string) string { return "" }, Stdout: &output}}
	s.ReadConfirmation = func(prompt string) (string, error) {
		if !strings.Contains(prompt, "example-app") {
			t.Fatalf("confirmation prompt %q", prompt)
		}
		return "example-app", nil
	}
	root := New(t.Context(), Options{})
	cmd, _, err := root.Find([]string{"plan", "apply"})
	if err != nil {
		t.Fatal(err)
	}
	plan := client.ChangePlan{Status: &client.ChangePlanStatus{Risk: client.RiskDestructive, SubjectName: new("example-app")}}
	if err := s.confirmPlan(t.Context(), cmd, plan, nil); err != nil {
		t.Fatal(err)
	}
	s.nonInteractive = true
	for _, value := range []string{"other-app", "example-app"} {
		if err := cmd.Flags().Set("confirm", value); err != nil {
			t.Fatal(err)
		}
		err := s.confirmPlan(t.Context(), cmd, plan, nil)
		if (value == "example-app") != (err == nil) {
			t.Fatalf("confirmation %q: %v", value, err)
		}
	}
}

func TestYAMLUsesBlockCollections(t *testing.T) {
	var output bytes.Buffer
	s := session{Options: Options{Stdout: &output}, output: "yaml"}
	value := map[string]any{"items": []map[string]int{{"value": 1}}}
	if err := s.writeValue(value, nil); err != nil {
		t.Fatal(err)
	}
	if output.String() != "items:\n  - value: 1\n" {
		t.Fatalf("unexpected YAML: %q", output.String())
	}
}

func TestLogLimitRequiresTerminalRecord(t *testing.T) {
	const heartbeat = `{"kind":"heartbeat","at":"2026-12-03T00:00:00Z"}` + "\n"
	const end = `{"kind":"end","reason":"limit","cursor":"abc","at":"2026-12-03T00:00:00Z"}` + "\n"
	s := session{Options: Options{Stdout: io.Discard}}
	for _, stream := range []struct {
		body string
		code errcode.Code
	}{
		{strings.Repeat(heartbeat, 999) + end, ""},
		{strings.Repeat(heartbeat, 1000) + end, errcode.PLATFORM002},
	} {
		got, err := s.consumeStream(reply{200, ndjsonType, io.NopCloser(strings.NewReader(stream.body))}, nil, "")
		if stream.code == "" {
			if err != nil || got.reason != client.StreamEndReasonLimit {
				t.Fatalf("stream end %+v: %v", got, err)
			}
		} else if !errors.Is(err, stream.code) {
			t.Fatalf("stream without terminal record: %v", err)
		}
	}
}
