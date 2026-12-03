package routing

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

const DefaultChallengeTTL = 7 * 24 * time.Hour

type TXTLookup interface {
	LookupTXT(context.Context, string) ([]string, error)
}

// ObserveTXT keeps the authoritative query and independent recursive view separate.
func ObserveTXT(authority, public TXTLookup) TXTObserver {
	return func(ctx context.Context, name string) (TXTObservations, error) {
		if authority == nil || public == nil {
			return TXTObservations{}, errcode.ROUTE002
		}
		fromAuthority, err := authority.LookupTXT(ctx, name+".")
		if err != nil {
			return TXTObservations{}, err
		}
		fromPublic, err := public.LookupTXT(ctx, name+".")
		if err != nil {
			return TXTObservations{}, err
		}
		return TXTObservations{Authoritative: fromAuthority, Public: fromPublic}, nil
	}
}
