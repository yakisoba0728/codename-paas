//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func checkBootstrapTokenRevocation(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	for _, role := range []string{"codename_api", "codename_recovery"} {
		t.Run("BootstrapTokenRevocation/"+role, func(t *testing.T) {
			tx, err := admin.Begin(ctx)
			require(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			installation := newFixtureID(t).String()
			_, err = tx.Exec(ctx, `
INSERT INTO codename.installations (id, access_profile, isolation_profile, management_origin)
VALUES ($1, 'local', 'standard', 'https://localhost:8443')`, installation)
			require(t, err)
			_, err = tx.Exec(ctx, `
INSERT INTO codename.bootstrap_tokens (installation_id, token_mac, expires_at)
VALUES ($1, sha256('revoke'), now() + interval '10 minutes'),
       ($1, sha256('consume'), now() + interval '10 minutes')`, installation)
			require(t, err)
			_, err = tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{role}.Sanitize())
			require(t, err)
			_, err = tx.Exec(ctx, "SELECT set_config('app.installation_id', $1, true)", installation)
			require(t, err)
			result, err := tx.Exec(ctx, `
UPDATE codename.bootstrap_tokens SET consumed_at=now()
WHERE installation_id=$1 AND token_mac=sha256('consume') AND revoked_at IS NULL AND consumed_at IS NULL`, installation)
			require(t, err)
			if result.RowsAffected() != 1 {
				t.Fatal("the role could not consume an active token")
			}
			result, err = tx.Exec(ctx, `
UPDATE codename.bootstrap_tokens SET revoked_at=now()
WHERE installation_id=$1 AND token_mac=sha256('revoke') AND revoked_at IS NULL`, installation)
			require(t, err)
			if result.RowsAffected() != 1 {
				t.Fatal("the role could not first revoke a token")
			}
			for _, value := range []string{"NULL", "revoked_at + interval '1 second'"} {
				attempt, err := tx.Begin(ctx)
				require(t, err)
				_, updateErr := attempt.Exec(ctx, "UPDATE codename.bootstrap_tokens SET revoked_at="+value+
					" WHERE installation_id=$1 AND token_mac=sha256('revoke')", installation)
				require(t, attempt.Rollback(ctx))
				var pgErr *pgconn.PgError
				if !errors.As(updateErr, &pgErr) || pgErr.Code != "23514" {
					t.Fatalf("changing revocation to %s returned %v, want SQLSTATE 23514", value, updateErr)
				}
			}
		})
	}
}
