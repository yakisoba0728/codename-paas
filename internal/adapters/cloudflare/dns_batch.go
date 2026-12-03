package cloudflare

import (
	"context"
	"encoding/json"
	"net/url"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const maxRouteRecords = 16

type RouteRecord struct {
	Intent    ports.OwnedRecordIntent
	TTL       uint32
	RemoteRef ports.ProviderRecordRef
}

type batchRecord struct {
	record
	TTL uint32 `json:"ttl"`
}

type batchDelete struct {
	ID string `json:"id"`
}

type dnsBatch struct {
	Delete []batchDelete `json:"deletes"`
	Create []batchRecord `json:"posts"`
}

// ReplaceRouteRecords submits a single batch after revalidating the complete
// owned record set. A read reconciles a lost or ambiguous write response.
func (d DNS) ReplaceRouteRecords(ctx context.Context, zone ports.ZoneRef, previous, next []RouteRecord) error {
	before, err := d.routeRecords(zone, previous)
	if err != nil {
		return err
	}
	after, err := d.routeRecords(zone, next)
	if err != nil || !validTransition(before, after) {
		return errcode.REQ006
	}
	host := ports.Hostname(before[0].Name)
	if err := d.authorize(ctx, zone, host); err != nil {
		return &Failure{unknown: true, code: errcode.Of(err)}
	}
	current, err := d.queryRouteRecords(ctx, host)
	if err != nil {
		return &Failure{unknown: true, code: errcode.Of(err)}
	}
	if matchesRouteRecords(current, after) {
		return nil
	}
	if !matchesApprovedRouteRecords(current, before) {
		return &Failure{unknown: true, code: errcode.DNS001}
	}
	return d.replaceRouteRecords(ctx, host, current, after)
}

func validTransition(before, after []batchRecord) bool {
	a, b := before[0], after[0]
	return a.Name == b.Name && a.Comment == b.Comment && (a.Type == "CNAME") != (b.Type == "CNAME")
}

func (d DNS) routeRecords(zone ports.ZoneRef, input []RouteRecord) ([]batchRecord, error) {
	if len(input) == 0 || len(input) > maxRouteRecords {
		return nil, errcode.REQ006
	}
	first := input[0].Intent.Record
	records := make([]batchRecord, 0, len(input))
	seen := make(map[string]bool, len(input))
	for _, item := range input {
		rec, err := d.desiredRecord(zone, item.Intent)
		if err != nil || rec.Name != string(first.Host) || rec.Comment != first.OwnerMarker ||
			item.TTL == 0 || item.TTL > 86400 || (rec.Type == "CNAME" && len(input) != 1) || seen[rec.Content] ||
			(item.RemoteRef != "" && !hexID(string(item.RemoteRef))) {
			return nil, errcode.REQ006
		}
		seen[rec.Content] = true
		rec.ID = string(item.RemoteRef)
		records = append(records, batchRecord{record: rec, TTL: item.TTL})
	}
	return records, nil
}

func (d DNS) queryRouteRecords(ctx context.Context, host ports.Hostname) ([]batchRecord, error) {
	const limit = 100
	path := query(d.path(), url.Values{"name.exact": {string(host)}, "per_page": {"100"}})
	var records []batchRecord
	if err := d.client.call(ctx, "GET", path, nil, &records); err != nil {
		return nil, err
	}
	if len(records) >= limit {
		return nil, errcode.DNS001
	}
	selected := make([]batchRecord, 0, min(len(records), maxRouteRecords))
	seen := make(map[string]bool)
	for _, rec := range records {
		if rec.Type != "A" && rec.Type != "AAAA" && rec.Type != "CNAME" {
			continue
		}
		if rec.Name != string(host) || !hexID(rec.ID) || seen[rec.ID] {
			return nil, errcode.PROVIDER002
		}
		seen[rec.ID] = true
		selected = append(selected, rec)
	}
	return selected, nil
}

func matchesRouteRecords(current, expected []batchRecord) bool {
	if len(current) != len(expected) {
		return false
	}
	remaining := make(map[batchRecord]bool, len(expected))
	for _, rec := range expected {
		rec.ID = ""
		remaining[rec] = true
	}
	for _, rec := range current {
		rec.ID = ""
		if !remaining[rec] {
			return false
		}
		delete(remaining, rec)
	}
	return true
}

func matchesApprovedRouteRecords(current, expected []batchRecord) bool {
	if !matchesRouteRecords(current, expected) {
		return false
	}
	ids := make(map[string]batchRecord, len(current))
	for _, rec := range current {
		ids[rec.ID] = rec
	}
	for _, rec := range expected {
		if rec.ID != "" && ids[rec.ID] != rec {
			return false
		}
	}
	return true
}

// DeleteRouteRecords removes only the complete approved owned RRset.
func (d DNS) DeleteRouteRecords(ctx context.Context, zone ports.ZoneRef, expected []RouteRecord) error {
	want, err := d.routeRecords(zone, expected)
	if err != nil {
		return err
	}
	for _, rec := range want {
		if rec.ID == "" {
			return errcode.DNS001
		}
	}
	host := ports.Hostname(want[0].Name)
	if err := d.authorize(ctx, zone, host); err != nil {
		return err
	}
	current, err := d.queryRouteRecords(ctx, host)
	if err != nil || len(current) == 0 {
		return err
	}
	if !matchesApprovedRouteRecords(current, want) {
		return &Failure{unknown: true, code: errcode.DNS001}
	}
	return d.replaceRouteRecords(ctx, host, current, nil)
}

// ObserveRouteRecords returns provider IDs only after proving the whole owned set matches.
func (d DNS) ObserveRouteRecords(ctx context.Context, zone ports.ZoneRef, expected []RouteRecord) ([]RouteRecord, error) {
	want, err := d.routeRecords(zone, expected)
	if err != nil {
		return nil, err
	}
	host := ports.Hostname(want[0].Name)
	if err := d.authorize(ctx, zone, host); err != nil {
		return nil, err
	}
	current, err := d.queryRouteRecords(ctx, host)
	if err != nil {
		return nil, err
	}
	if !matchesRouteRecords(current, want) {
		return nil, errcode.DNS001
	}
	out := make([]RouteRecord, 0, len(current))
	for _, rec := range current {
		out = append(out, RouteRecord{Intent: ports.OwnedRecordIntent{Record: rec.state(zone).Record, Proxy: rec.Proxied},
			TTL: rec.TTL, RemoteRef: ports.ProviderRecordRef(rec.ID)})
	}
	return out, nil
}

func (d DNS) replaceRouteRecords(ctx context.Context, host ports.Hostname, before, after []batchRecord) error {
	batch := dnsBatch{Create: make([]batchRecord, 0, len(after)), Delete: make([]batchDelete, 0, len(before))}
	for _, rec := range after {
		rec.ID = ""
		batch.Create = append(batch.Create, rec)
	}
	for _, rec := range before {
		batch.Delete = append(batch.Delete, batchDelete{ID: rec.ID})
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return errcode.REQ006
	}
	err = d.client.call(ctx, "POST", d.path()+"/batch", body, nil)
	if err != nil && !unknown(err) {
		return err
	}

	verify, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	current, queryErr := d.queryRouteRecords(verify, host)
	if queryErr == nil && matchesRouteRecords(current, after) {
		return nil
	}
	return &Failure{unknown: true, code: errcode.DNS001}
}

// OwnedRouteRecords captures the provider's current TTL together with the
// records used for conditional replacement and restoration.
func (d DNS) OwnedRouteRecords(ctx context.Context, account ports.ProviderAccountRef, zone ports.ZoneRef, host ports.Hostname, marker string) ([]RouteRecord, error) {
	if !d.ownedMarker(marker) {
		return nil, errcode.DNS001
	}
	if err := d.CheckHostScope(ctx, account, zone, host); err != nil {
		return nil, err
	}
	records, err := d.queryRouteRecords(ctx, host)
	if err != nil {
		return nil, err
	}
	result := make([]RouteRecord, 0, len(records))
	for _, record := range records {
		expected := record.state(zone).Record
		if expected.OwnerMarker != marker || !validContent(expected, record.Proxied) || record.TTL == 0 || record.TTL > 86400 {
			return nil, errcode.DNS001
		}
		result = append(result, RouteRecord{Intent: ports.OwnedRecordIntent{Record: expected, Proxy: record.Proxied}, TTL: record.TTL, RemoteRef: ports.ProviderRecordRef(record.ID)})
	}
	return result, nil
}
