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

// PostgresMigrationStatements splits a goose Up section the way goose runs it. A
// transactional migration runs as one multi-statement string. A NO
// TRANSACTION migration runs each statement on its own, because CREATE INDEX
// CONCURRENTLY cannot run inside a transaction block; a statement ends at a
// line ending in a semicolon outside StatementBegin and StatementEnd.
func PostgresMigrationStatements(up string) []string {
	if !strings.Contains(up, "-- +goose NO TRANSACTION") {
		return []string{up}
	}
	var statements []string
	var current strings.Builder
	block := false
	for line := range strings.Lines(up) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "-- +goose StatementBegin"):
			block = true
		case strings.HasPrefix(trimmed, "-- +goose StatementEnd"):
			block = false
			statements = append(statements, current.String())
			current.Reset()
		case strings.HasPrefix(trimmed, "-- +goose"):
		default:
			current.WriteString(line)
			if !block && strings.HasSuffix(trimmed, ";") {
				statements = append(statements, current.String())
				current.Reset()
			}
		}
	}
	return statements
}
