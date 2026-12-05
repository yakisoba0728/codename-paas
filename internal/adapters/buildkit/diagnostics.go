package buildkit

import (
	"errors"
	"strings"

	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

const stderrBudget = 2048

// commandDiagnostic carries the redacted stderr tail of a failed Docker command.
// Build containers have no log driver, so this is the only record of the cause.
type commandDiagnostic struct {
	command, stderr string
	cause           error
}

func (err *commandDiagnostic) Error() string { return err.cause.Error() }
func (err *commandDiagnostic) Unwrap() error { return err.cause }

func (session buildSession) diagnose(args []string, stderr []byte, cause error) error {
	// Redaction drops line breaks. A visible mark keeps lines apart and, unlike
	// leading whitespace, does not continue a masked header onto the next line.
	tail := strings.TrimSpace(session.redactor.Tail(strings.ReplaceAll(strings.TrimSpace(string(stderr)), "\n", "\n| "), stderrBudget))
	if tail == "" {
		return cause
	}
	return &commandDiagnostic{command: commandLabel(args), stderr: tail, cause: cause}
}

// commandLabel names a command without its variable operands.
func commandLabel(args []string) string {
	if len(args) >= 5 && args[1] == "exec" && args[3] == "buildctl" {
		return "buildctl " + args[4]
	}
	return strings.Join(args[:min(2, len(args))], " ")
}

// FailureDiagnostic returns the redacted stderr of the command that failed the build.
func FailureDiagnostic(err error) string {
	var diagnostic *commandDiagnostic
	if !errors.As(err, &diagnostic) {
		return ""
	}
	return diagnostic.command + ": " + diagnostic.stderr
}

func buildRedactor(secrets map[string]secretvalue.Value) redact.Redactor {
	values := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		_ = secret.Reveal(func(value []byte) error {
			values = append(values, string(value))
			return nil
		})
	}
	return redact.New(values...)
}
