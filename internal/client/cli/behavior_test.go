package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestDestructiveConfirmationUsesPlanName(t *testing.T) {
	var output bytes.Buffer
	s := &session{Options: Options{CanPrompt: true, Getenv: func(string) string { return "" }, Stdout: &output}}
	root := New(t.Context(), Options{})
	cmd, _, err := root.Find([]string{"plan", "apply"})
	if err != nil {
		t.Fatal(err)
	}
	plan := client.ChangePlan{Status: &client.ChangePlanStatus{Risk: client.RiskDestructive, SubjectName: new("example-app")}}
	s.nonInteractive = true
	for _, value := range []string{"other-app", "example-app"} {
		if err := cmd.Flags().Set("confirm", value); err != nil {
			t.Fatal(err)
		}
		err := s.confirmPlan(t.Context(), cmd, plan)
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

type unreadableInput struct{ t *testing.T }

func (r unreadableInput) Read([]byte) (int, error) {
	r.t.Fatal("stdin read without explicit opt-in")
	return 0, io.EOF
}

func TestMFAInputRequiresExplicitStdinFlag(t *testing.T) {
	options := Options{Stdin: unreadableInput{t: t}}
	if exit := Run(t.Context(), []string{"auth", "login", "--server", "https://example.test"}, options); exit == 0 {
		t.Fatal("login accepted missing MFA input")
	}
}

func TestActionTOTPWithoutOptInDoesNotReadStdin(t *testing.T) {
	root := New(t.Context(), Options{Stdin: unreadableInput{t: t}})
	cmd, _, err := root.Find([]string{"approval", "approve"})
	if err != nil {
		t.Fatal(err)
	}
	s := session{}
	if _, err := s.actionTOTP(t.Context(), cmd); !errors.Is(err, errcode.AUTH003) {
		t.Fatalf("missing action TOTP returned %v", err)
	}
}

func TestStepUpFileIsRemovedAfterRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proof")
	proof := strings.Repeat("a", 43)
	if err := os.WriteFile(file, []byte(proof), 0o600); err != nil {
		t.Fatal(err)
	}
	root := New(t.Context(), Options{})
	cmd, _, err := root.Find([]string{"approval", "approve"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set("step-up-file", file); err != nil {
		t.Fatal(err)
	}
	if got, err := stepUpFromFile(cmd); got != proof || err != nil {
		t.Fatalf("proof read failed: %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("proof file still present: %v", err)
	}
}

// R6ABV-006: the server refuses an approval reference on an apply confirmed by step-up, so the pair is
// refused before a code is read or a proof is requested.
func TestApplyStepUpRefusesApprovalRef(t *testing.T) {
	root := New(t.Context(), Options{Stdin: unreadableInput{t: t}})
	cmd, _, err := root.Find([]string{"plan", "apply"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Flags().Set("totp-stdin", "true"); err != nil {
		t.Fatal(err)
	}
	plan := client.ChangePlan{Status: &client.ChangePlanStatus{Digest: "sha256:" + strings.Repeat("a", 64),
		Conditions: []client.Condition{{Type: "ApplyStepUpRequired", Status: "True"}}}}
	approval := client.UID{1}
	s := session{}
	if _, err := s.applyActionProof(t.Context(), cmd, nil, plan, client.ApplyInput{ApprovalRef: &approval}, nil); !errors.Is(err, errcode.CLI001) {
		t.Fatalf("step-up apply with an approval reference returned %v", err)
	}
}
