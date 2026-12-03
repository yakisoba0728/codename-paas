package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
)

type DNS struct{ client *Client }

var _ ports.DNSProvider = DNS{}

func (c *Client) DNS() DNS { return DNS{client: c} }

func (d DNS) CheckAccess(ctx context.Context, account ports.ProviderAccountRef, zone ports.ZoneRef) (ports.ScopeReport, error) {
	report := ports.ScopeReport{Account: account, Zone: zone}
	_, err := d.CheckScope(ctx, account, zone)
	report.Verified = err == nil
	return report, err
}

func (d DNS) CheckScope(ctx context.Context, account ports.ProviderAccountRef, zone ports.ZoneRef) (TokenScope, error) {
	if account != d.client.scope.Account || zone != d.client.scope.Zone || d.client.scope.ZoneID == "" {
		return TokenScope{}, errcode.PROVIDER001
	}
	_, report, err := d.client.checkZone(ctx)
	return report, err
}

type record struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Comment string `json:"comment"`
	Proxied bool   `json:"proxied"`
}

func (r record) state(zone ports.ZoneRef) ports.ProviderRecordState {
	return ports.ProviderRecordState{Ref: ports.ProviderRecordRef(r.ID), Record: ports.ExpectedRecord{
		Zone: zone, Host: ports.Hostname(r.Name), Type: r.Type, Value: r.Content, OwnerMarker: r.Comment,
	}}
}

func (d DNS) authorize(ctx context.Context, zone ports.ZoneRef, host ports.Hostname) error {
	if zone != d.client.scope.Zone || d.client.scope.ZoneID == "" {
		return errcode.PROVIDER001
	}
	name, err := validate.DNSName(string(host))
	if err != nil || name != string(host) {
		return errcode.REQ006
	}
	zoneName, _, err := d.client.checkZone(ctx)
	if err != nil {
		return err
	}
	if name != zoneName && !strings.HasSuffix(name, "."+zoneName) {
		return errcode.PROVIDER001
	}
	return nil
}

func (d DNS) path() string { return d.client.zonePath() + "/dns_records" }

func (d DNS) find(ctx context.Context, host ports.Hostname) (record, error) {
	var records []record
	path := query(d.path(), url.Values{"name.exact": {string(host)}, "per_page": {"2"}})
	if err := d.client.call(ctx, "GET", path, nil, &records); err != nil {
		return record{}, err
	}
	switch len(records) {
	case 0:
		return record{}, nil
	case 1:
		if records[0].Name == string(host) && hexID(records[0].ID) {
			return records[0], nil
		}
		return record{}, errcode.PROVIDER002
	default:
		return record{}, errcode.DNS001
	}
}

func (d DNS) Lookup(ctx context.Context, zone ports.ZoneRef, host ports.Hostname) (ports.ProviderRecordState, error) {
	if err := d.authorize(ctx, zone, host); err != nil {
		return ports.ProviderRecordState{}, err
	}
	found, err := d.find(ctx, host)
	if err != nil || found.ID == "" {
		return ports.ProviderRecordState{}, err
	}
	if !d.ownedMarker(found.Comment) || !validContent(found.state(zone).Record, found.Proxied) {
		return ports.ProviderRecordState{}, errcode.DNS001
	}
	return found.state(zone), nil
}

type DNSReceipt struct {
	Ref     ports.ProviderRecordRef
	Created bool
}

func (d DNS) Reconcile(ctx context.Context, zone ports.ZoneRef, intent ports.OwnedRecordIntent) (ports.ProviderRecordRef, error) {
	receipt, err := d.Ensure(ctx, zone, intent)
	return receipt.Ref, err
}

func (d DNS) Ensure(ctx context.Context, zone ports.ZoneRef, intent ports.OwnedRecordIntent) (DNSReceipt, error) {
	desired, err := d.desiredRecord(zone, intent)
	if err != nil {
		return DNSReceipt{}, err
	}
	if err := d.authorize(ctx, zone, intent.Record.Host); err != nil {
		return DNSReceipt{}, err
	}
	found, err := d.find(ctx, intent.Record.Host)
	if err != nil {
		return DNSReceipt{}, err
	}
	if found.ID != "" {
		desired.ID = found.ID
		if found != desired {
			return DNSReceipt{}, errcode.DNS001
		}
		return DNSReceipt{Ref: ports.ProviderRecordRef(found.ID)}, nil
	}
	created, err := d.write(ctx, "POST", d.path(), desired)
	if err == nil {
		return DNSReceipt{Ref: ports.ProviderRecordRef(created.ID), Created: true}, nil
	}
	if unknown(err) {
		observed, lookupErr := d.find(ctx, intent.Record.Host)
		desired.ID = observed.ID
		if lookupErr == nil && observed.ID != "" && observed == desired {
			return DNSReceipt{Ref: ports.ProviderRecordRef(observed.ID)}, nil
		}
	}
	return DNSReceipt{}, err
}

func (d DNS) UpdateOwned(ctx context.Context, previous ports.ProviderRecordState, intent ports.OwnedRecordIntent) error {
	zone := previous.Record.Zone
	desired, err := d.desiredRecord(zone, intent)
	if err != nil {
		return err
	}
	if previous.Record.Host != intent.Record.Host || previous.Record.Type != intent.Record.Type ||
		previous.Record.OwnerMarker != intent.Record.OwnerMarker || !hexID(string(previous.Ref)) {
		return errcode.DNS001
	}
	if err := d.authorize(ctx, zone, previous.Record.Host); err != nil {
		return err
	}
	found, err := d.find(ctx, previous.Record.Host)
	if err != nil {
		return err
	}
	if !matches(found, previous.Ref, previous.Record) {
		return errcode.DNS001
	}
	desired.ID = found.ID
	_, err = d.write(ctx, "PATCH", d.path()+"/"+found.ID, desired)
	if unknown(err) {
		observed, lookupErr := d.find(ctx, previous.Record.Host)
		if lookupErr == nil && observed == desired {
			return nil
		}
	}
	return err
}

func (d DNS) DeleteOwned(ctx context.Context, zone ports.ZoneRef, ref ports.ProviderRecordRef, expected ports.ExpectedRecord) error {
	if zone != expected.Zone || !d.ownedMarker(expected.OwnerMarker) || !hexID(string(ref)) {
		return errcode.DNS001
	}
	if err := d.authorize(ctx, zone, expected.Host); err != nil {
		return err
	}
	found, err := d.find(ctx, expected.Host)
	if err != nil || found.ID == "" {
		return err
	}
	if !matches(found, ref, expected) {
		return errcode.DNS001
	}
	err = d.client.call(ctx, "DELETE", d.path()+"/"+string(ref), nil, nil)
	if err == nil || notFound(err) || unknown(err) {
		observed, lookupErr := d.find(ctx, expected.Host)
		if lookupErr == nil && observed.ID == "" {
			return nil
		}
		if err == nil {
			return errors.Join(&Failure{unknown: true, code: errcode.PROVIDER002}, lookupErr)
		}
	}
	return err
}

func matches(found record, ref ports.ProviderRecordRef, expected ports.ExpectedRecord) bool {
	state := found.state(expected.Zone)
	return ref == state.Ref && expected == state.Record
}

func (d DNS) write(ctx context.Context, method, path string, desired record) (record, error) {
	payload := desired
	payload.ID = ""
	body, err := json.Marshal(payload)
	if err != nil {
		return record{}, errcode.REQ006
	}
	var actual record
	if err := d.client.call(ctx, method, path, body, &actual); err != nil {
		return record{}, err
	}
	if desired.ID == "" && hexID(actual.ID) {
		desired.ID = actual.ID
	}
	if actual != desired || desired.ID == "" {
		return record{}, &Failure{unknown: true, code: errcode.PROVIDER002}
	}
	return actual, nil
}

func (d DNS) desiredRecord(zone ports.ZoneRef, intent ports.OwnedRecordIntent) (record, error) {
	value := intent.Record
	if value.Zone != zone || !d.ownedMarker(value.OwnerMarker) || !validContent(value, intent.Proxy) {
		return record{}, errcode.REQ006
	}
	return record{Name: string(value.Host), Type: value.Type, Content: value.Value, Comment: value.OwnerMarker, Proxied: intent.Proxy}, nil
}

func (d DNS) ownedMarker(marker string) bool {
	prefix := "codename:" + d.client.scope.InstallationID.String()[:8] + ":"
	route, ok := strings.CutPrefix(marker, prefix)
	return ok && validate.UUID(route) == nil && route != (ports.ID{}).String()
}

func validContent(record ports.ExpectedRecord, proxy bool) bool {
	switch record.Type {
	case "A", "AAAA":
		addr, err := netip.ParseAddr(record.Value)
		return err == nil && addr.String() == record.Value && addr.IsGlobalUnicast() && !addr.IsPrivate() &&
			!addr.Is4In6() && addr.Zone() == "" && !netip.MustParsePrefix("100.64.0.0/10").Contains(addr) &&
			(addr.Is4() == (record.Type == "A"))
	case "CNAME":
		id, ok := strings.CutSuffix(record.Value, ".cfargotunnel.com")
		return proxy && ok && validate.UUID(id) == nil
	default:
		return false
	}
}

// CheckHostScope proves that the approved account can manage this hostname.
func (d DNS) CheckHostScope(ctx context.Context, account ports.ProviderAccountRef, zone ports.ZoneRef, host ports.Hostname) error {
	if account != d.client.scope.Account {
		return errcode.PROVIDER001
	}
	return d.authorize(ctx, zone, host)
}
