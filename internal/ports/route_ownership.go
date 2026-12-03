package ports

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

type HostClaim struct {
	Host         runtime.ApprovedHostname
	Installation ID
	Organization ID
	Route        ID
}

type PendingTXT struct {
	Value     string
	ExpiresAt time.Time
}

type PendingTXTStore interface {
	GetOrIssue(context.Context, HostClaim, PendingTXT, time.Time) (PendingTXT, error)
}

type HostBindingStore interface {
	Lookup(context.Context, runtime.ApprovedHostname) (HostClaim, error)
	Reserve(context.Context, HostClaim, PendingTXT) error
}

// VerifyRouteTXT checks a pending value against both DNS views before reservation.
type VerifyRouteTXT func(context.Context, HostClaim, PendingTXT, time.Time) error
