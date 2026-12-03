package ports

import "errors"

var (
	// ErrUpgradeFence reports an installation upgrade fence change that the
	// database refused, so nothing was committed.
	ErrUpgradeFence = errors.New("installation upgrade fence could not advance")
	// ErrMigrationBusy reports that another installation migration run holds
	// the executor lock or still has a session in the database, so this run
	// changed nothing.
	ErrMigrationBusy = errors.New("another installation migration run is in progress")
)

// MigrationLockTimeout bounds each lock wait of an installation migration
// session, the executor's and goose's, so that neither a run nor the backend
// that a killed run left waits behind a lock longer than this (FV-R6D-002).
// It is in PostgreSQL's display form, which the pool compares with
// current_setting.
const MigrationLockTimeout = "1min"
