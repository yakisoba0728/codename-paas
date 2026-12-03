//go:build integration

package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// PostgresInstallSQL prepares roles, database grants and schemas for a fresh fixture.
func PostgresInstallSQL(t testing.TB, directory, database string) string {
	t.Helper()
	name := pgx.Identifier{database}.Sanitize()
	var batch strings.Builder
	for _, file := range []string{"roles.sql", "database-access.sql", "new-install-schemas.sql"} {
		data, err := os.ReadFile(filepath.Join(directory, file))
		if err != nil {
			t.Fatal(err)
		}
		batch.WriteString(strings.ReplaceAll(string(data), `:"DBNAME"`, name))
		batch.WriteByte('\n')
	}
	return batch.String()
}
