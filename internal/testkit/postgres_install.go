//go:build integration

package testkit

import (
	"strings"
	"testing"
)

// PostgresInstallSQL prepares roles, database grants and schemas for a fresh fixture.
func PostgresInstallSQL(t testing.TB, directory, database string) string {
	t.Helper()
	return PostgresRoleSQL(t, directory, database, true)
}

// PostgresMigrationBatches preserves Goose transaction boundaries in fixtures.
func PostgresMigrationBatches(up string) []string {
	if !strings.HasPrefix(up, "-- +goose NO TRANSACTION") {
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
		case trimmed == "" || strings.HasPrefix(trimmed, "--"):
		default:
			statement.WriteString(line)
			statement.WriteByte('\n')
			if !block && strings.HasSuffix(trimmed, ";") {
				flush()
			}
		}
	}
	flush()
	return batches
}
