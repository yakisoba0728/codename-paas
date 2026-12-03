package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func TestTenantWriteHoldsOrganizationLockBeforeCallback(t *testing.T) {
	ctx, store := openFixture(t, API)
	_, peer := openFixture(t, API)
	key := "api-tenant/" + scopeA.Ref().OrganizationID.String()
	for _, tc := range []struct {
		name string
		mode ports.TxMode
		want bool
	}{
		{"read-only does not serialize mutations", ports.ReadOnly, true},
		{"write holds organization lock", ports.ReadWrite, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.InTenantTx(ctx, scopeA, tc.mode, func(ctx context.Context, _ ports.TenantTx) error {
				return peer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
					var acquired bool
					err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))", key).Scan(&acquired)
					if err == nil && acquired != tc.want {
						t.Errorf("peer acquired organization lock = %t, want %t", acquired, tc.want)
					}
					return err
				})
			})
			requireOK(t, err)
		})
	}
}

func TestTenantTransactionReportsFailedCommit(t *testing.T) {
	ctx, store := openFixture(t, API)
	err := store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		_, err := tx.(*tenantTx).raw.Exec(ctx, "SELECT 1 / 0")
		requireState(t, err, "22012")
		return nil
	})
	if !errors.Is(err, pgx.ErrTxCommitRollback) {
		t.Fatalf("failed commit returned %v, want %v", err, pgx.ErrTxCommitRollback)
	}
}
