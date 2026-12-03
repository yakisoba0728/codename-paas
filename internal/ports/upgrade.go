package ports

import "errors"

// ErrUpgradeFence reports an installation upgrade fence change that the
// database refused, so nothing was committed.
var ErrUpgradeFence = errors.New("installation upgrade fence could not advance")
