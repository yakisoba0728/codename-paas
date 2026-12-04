//go:build integration

package testkit

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// PostgresInstallSQL prepares roles, database grants and schemas for a fresh fixture.
func PostgresInstallSQL(t testing.TB, directory, database string) string {
	t.Helper()
	return PostgresRoleSQL(t, directory, database, true)
}

// PostgresMigrationStatements preserves Goose transaction boundaries in fixtures.
func PostgresMigrationStatements(up string) []string {
	if !strings.Contains(up, "-- +goose NO TRANSACTION") {
		return []string{up}
	}
	var batches []string
	var statement strings.Builder
	flush := func() {
		if statement.Len() != 0 {
			batches = append(batches, statement.String())
			statement.Reset()
		}
	}
	block := false
	for line := range strings.Lines(up) {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "-- +goose StatementBegin":
			flush()
			block = true
		case trimmed == "-- +goose StatementEnd":
			flush()
			block = false
		case strings.HasPrefix(trimmed, "-- +goose"):
		case statement.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "--")):
			// goose skips comments and blank lines before a statement.
		default:
			statement.WriteString(line)
			if !block && strings.HasSuffix(trimmed, ";") {
				flush()
			}
		}
	}
	flush()
	return batches
}

// RunPostgresFixtureCommand executes a native PostgreSQL fixture tool with fixed arguments.
func RunPostgresFixtureCommand(t testing.TB, ctx context.Context, path, input string, args ...string) string {
	t.Helper()
	program, err := execargv.Approve(execargv.Policy{Path: path, Directory: t.TempDir(),
		Timeout: 45 * time.Second, MaxOutput: 128 << 10,
		AllowArgs: func(actual []string) bool { return slices.Equal(actual, args) },
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := program.Run(ctx, []byte(input), args...)
	if err != nil {
		t.Fatalf("cannot run PostgreSQL fixture: %v\n%s", err, out.Stderr)
	}
	return strings.TrimSpace(string(out.Stdout))
}
