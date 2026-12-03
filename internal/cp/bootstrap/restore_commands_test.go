package bootstrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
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

func TestRestoreEntryRequiresLocalRoot(t *testing.T) {
	if localRoot() {
		t.Skip("non-root command fixture")
	}
	for _, args := range [][]string{{"status"}, {"continue"}, {"exclude", "target", "--reason", "reason"}, {"--from", "archive"}} {
		var output bytes.Buffer
		if code := runRestoreCommand(t.Context(), args, &output); code != 2 || !strings.Contains(output.String(), "local root") {
			t.Errorf("non-root restore %q returned %d", args, code)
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
