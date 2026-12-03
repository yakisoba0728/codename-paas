//go:build integration

package testkit

import "testing"

// PostgresInstallSQL prepares roles, database grants and schemas for a fresh fixture.
func PostgresInstallSQL(t testing.TB, directory, database string) string {
	t.Helper()
	return PostgresRoleSQL(t, directory, database, true)
}
