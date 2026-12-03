package bootstrap

import (
	"context"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// RouteBatch binds the approved old and new sets to a single zone. The caller
// persists the prior set and observed TTL before scheduling the switch.
func RouteBatch(dns cloudflare.DNS, zone ports.ZoneRef, installation, route ports.ID,
	before, after []cloudflare.RouteRecord,
) (func(context.Context, bool) error, time.Duration, error) {
	marker, err := providers.DNSOwnerMarker(installation, route)
	if err != nil || len(before) == 0 || len(after) == 0 {
		return nil, 0, errcode.DNS001
	}
	for _, item := range slices.Concat(before, after) {
		rec := item.Intent.Record
		if item.TTL == 0 || item.TTL > 86400 || rec.OwnerMarker != marker || rec.Zone != zone {
			return nil, 0, errcode.DNS001
		}
	}
	var ttl uint32
	for _, item := range before {
		recordTTL := item.TTL
		if recordTTL == 1 || item.Intent.Proxy {
			recordTTL = 300
		}
		ttl = max(ttl, recordTTL)
	}
	before, after = slices.Clone(before), slices.Clone(after)
	return func(ctx context.Context, restore bool) error {
		if restore {
			return dns.ReplaceRouteRecords(ctx, zone, after, before)
		}
		return dns.ReplaceRouteRecords(ctx, zone, before, after)
	}, time.Duration(ttl) * time.Second, nil
}
