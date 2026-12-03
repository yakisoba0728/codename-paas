package postgres

import (
	"context"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (store *Store) Bootstrapped(ctx context.Context, installation ports.ID) (bool, error) {
	if store.role != API || installation == (ports.ID{}) {
		return false, ErrTenantScope
	}
	var initialized bool
	err := store.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		id := postgresID(installation)
		if err := sqlgen.New(tx).BindInstallation(ctx, id); err != nil {
			return databaseError("could not bind API installation", err)
		}
		return rowError("could not read installation status", tx.QueryRow(ctx, `
SELECT bootstrapped_at IS NOT NULL FROM installations WHERE id = $1`, id).Scan(&initialized))
	})
	return initialized, err
}
