package ports

import "errors"

var (
	// ErrUpgradeFence reports an installation upgrade fence change that the
	// database refused, so nothing was committed.
	ErrUpgradeFence = errors.New("installation upgrade fence could not advance")
	// ErrMigrationBusy reports that another installation migration run holds
	// the executor lock, so this run changed nothing.
	ErrMigrationBusy = errors.New("another installation migration run is in progress")
)
