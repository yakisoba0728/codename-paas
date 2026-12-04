package bootstrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestRestoreCommandsUseCanonicalTargetReferences(t *testing.T) {
	const ref = "org/00000000-0000-4000-8000-00000000000a/node/00000000-0000-4000-8000-00000000000b"
	command, err := parseRestoreCommand([]string{"exclude", ref, "--reason", "unreachable"})
	if err != nil || command.ref.Kind != recovery.NodeTarget || string(command.ref.Reference()) != ref || command.reason != "unreachable" {
		t.Fatalf("restore exclude parser returned %v, %v", command, err)
	}
	for _, invalid := range []string{strings.ToUpper(ref), ref + "/", strings.Replace(ref, "node", "member", 1)} {
		if _, err := parseRestoreCommand([]string{"exclude", invalid, "--reason", "test"}); err == nil {
			t.Errorf("restore admitted invalid reference %q", invalid)
		}
	}
	if _, err := parseRestoreCommand([]string{"exclude", ref}); err == nil {
		t.Fatal("restore exclusion without reason was accepted")
	}
}

func TestRestoreHandoverNamesAProviderAndAReason(t *testing.T) {
	const provider = "org/00000000-0000-4000-8000-00000000000a/provider/00000000-0000-4000-8000-00000000000c"
	command, err := parseRestoreCommand([]string{"handover", provider, "--reason", "token revoked in the provider console"})
	if err != nil || command.verb != "handover" || command.ref.Kind != recovery.ProviderTarget ||
		string(command.ref.Reference()) != provider || command.reason != "token revoked in the provider console" {
		t.Fatalf("restore handover parser returned %v, %v", command, err)
	}
	node := strings.Replace(provider, "provider", "node", 1)
	for _, args := range [][]string{
		{"handover", node, "--reason", "node targets are excluded, not handed over"},
		{"handover", provider},
		{"handover", provider, "--why", "reason"},
		{"handover", provider, "--reason", "reason", "extra"},
	} {
		if _, err := parseRestoreCommand(args); err == nil {
			t.Errorf("restore accepted %q", args)
		}
	}
}

func TestRestoreEntryRequiresLocalRoot(t *testing.T) {
	if localRoot() {
		t.Skip("non-root command fixture")
	}
	for _, args := range [][]string{{"status"}, {"continue"}, {"exclude", "target", "--reason", "reason"},
		{"handover", "target", "--reason", "reason"}} {
		var output bytes.Buffer
		if code := runRestoreCommand(t.Context(), args, &output); code != 2 || !strings.Contains(output.String(), "local root") {
			t.Errorf("non-root restore %q returned %d", args, code)
		}
	}
	for _, args := range [][]string{
		{"restore", "--from", "archive"},
		{"backup", "verify"},
		{"checkpoint", "key", "restore"},
	} {
		var output bytes.Buffer
		if exit := Run(t.Context(), args, &output); exit != 1 || output.String() != errcode.REQ006.Error()+"\n" {
			t.Errorf("non-root %q returned %d, %q", args, exit, output.String())
		}
	}
}

func TestRestoreFenceRequiresAnExplicitPreviousStop(t *testing.T) {
	args := []string{"continue", "--recovery-key", "/keys/recovery", "--node-ca", "/keys/node-ca", "--work-key", "/keys/work"}
	if _, err := parseRestoreTrust(args); err == nil {
		t.Fatal("trust fence accepted an unconfirmed previous control plane")
	}
	args = append(args, "--previous-cp-stopped")
	if opts, err := parseRestoreTrust(args); err != nil || !opts.previousStopped {
		t.Fatalf("confirmed trust fence returned %+v, %v", opts, err)
	}
	if _, err := parseRestoreTrust([]string{"unlock"}); err == nil {
		t.Fatal("unlock did not require a recovery key")
	}
}

func TestBreakGlassRequiresReasonAndMFASession(t *testing.T) {
	args := []string{"unlock", "--break-glass", "--recovery-key", "/keys/recovery"}
	if _, err := parseRestoreTrust(args); err == nil {
		t.Fatal("emergency authorization accepted no reason or operator MFA")
	}
	args = append(args, "--reason", "checkpoint storage lost")
	if _, err := parseRestoreTrust(args); err == nil {
		t.Fatal("emergency authorization accepted no operator MFA evidence")
	}
	args = append(args, "--operator-session-file", "/keys/operator-session")
	if _, err := parseRestoreTrust(args); err == nil {
		t.Fatal("emergency authorization accepted no database login rotation configuration")
	}
	args = append(args, "--db-logins-file", "/keys/database-logins")
	if _, err := parseRestoreTrust(args); err != nil {
		t.Fatalf("emergency authorization rejected both required fields: %v", err)
	}
}

func TestCheckpointReplayUsesRecoveryKit(t *testing.T) {
	const digest = "1234567800000000000000000000000000000000000000000000000000000000"
	args := []string{"continue", "--recovery-kit", "/keys/kit", "--checkpoint-head", "12:3:" + digest}
	if _, err := parseRestoreCommand(args); err != nil {
		t.Fatalf("checkpoint replay rejected the recovery kit and independent head: %v", err)
	}
}
