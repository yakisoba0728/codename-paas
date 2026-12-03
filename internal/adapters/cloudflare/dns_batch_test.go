package cloudflare_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const routeList = dnsPath + "?name.exact=" + appHost + "&per_page=100"

func TestRouteDNSBatch(t *testing.T) {
	edge := cloudflare.RouteRecord{Intent: dnsIntent("1.1.1.1"), TTL: 60}
	tunnel := cloudflare.RouteRecord{Intent: dnsIntent(tunnelID + ".cfargotunnel.com"), TTL: 1}
	tunnel.Intent.Record.Type, tunnel.Intent.Proxy = "CNAME", true
	old, newRecord := wireRecord(edge.Intent), wireRecord(tunnel.Intent)
	old["ttl"], newRecord["ttl"] = 60, 1
	oldRecord, currentRecord := []jsonObject{old}, []jsonObject{newRecord}
	getOld, getNew := cf("GET", routeList, oldRecord), cf("GET", routeList, currentRecord)
	batch := cf("POST", dnsPath+"/batch", nil)
	batch.check = func(r *http.Request) {
		var body map[string][]jsonObject
		readJSON(t, r, &body)
		if len(body) != 2 || len(body["deletes"]) != 1 || len(body["posts"]) != 1 ||
			body["deletes"][0]["id"] != recordID || body["posts"][0]["type"] != "CNAME" ||
			body["posts"][0]["comment"] != ownerMarker || body["posts"][0]["id"] != nil {
			t.Errorf("unexpected batch: %v", body)
		}
	}
	unknownWrite := providerFailure("POST", dnsPath+"/batch", 503)
	mismatch := cf("GET", routeList, []jsonObject{{"id": recordID, "type": "A", "name": appHost, "ttl": 60, "content": "8.8.8.8"}})
	for _, tc := range []struct {
		name    string
		calls   []exchange
		failed  bool
		unknown bool
	}{
		{"atomic", []exchange{getOld, batch, getNew}, false, false},
		{"retry", []exchange{getNew}, false, false},
		{"rejected", []exchange{getOld, providerFailure("POST", dnsPath+"/batch", 400)}, true, false},
		{"reconciled", []exchange{getOld, unknownWrite, getNew}, false, false},
		{"unknown", []exchange{getOld, unknownWrite, getOld}, true, true},
		{"foreign", []exchange{mismatch}, true, true},
		{"read failed", []exchange{providerFailure("GET", routeList, 503)}, true, true},
		{"invalid result", []exchange{cf("GET", routeList, []jsonObject{{"id": "bad", "type": "A"}})}, true, true},
		{"truncated result", []exchange{cf("GET", routeList, make([]jsonObject, 100))}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dns := newCloudflare(t, dnsCalls(tc.calls...)).DNS()
			err := dns.ReplaceRouteRecords(testkit.ProviderContext(t), zone, []cloudflare.RouteRecord{edge}, []cloudflare.RouteRecord{tunnel})
			var ambiguous interface{ OutcomeUnknown() bool }
			if (err != nil) != tc.failed || (errors.As(err, &ambiguous) && ambiguous.OutcomeUnknown()) != tc.unknown {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
	dns := newCloudflare(t, nil).DNS()
	for _, input := range [][]cloudflare.RouteRecord{nil, {edge, edge}, {{Intent: edge.Intent, TTL: 0}}} {
		if err := dns.ReplaceRouteRecords(testkit.ProviderContext(t), zone, input, []cloudflare.RouteRecord{tunnel}); !errors.Is(err, errcode.REQ006) {
			t.Fatalf("invalid prior records: %v", err)
		}
	}
	if err := dns.ReplaceRouteRecords(testkit.ProviderContext(t), zone, []cloudflare.RouteRecord{edge}, []cloudflare.RouteRecord{edge}); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("invalid transition: %v", err)
	}
}

func TestOwnedRouteRecordsObserveTTL(t *testing.T) {
	intent := dnsIntent("1.1.1.1")
	old := wireRecord(intent)
	old["ttl"] = 60
	dns := newCloudflare(t, dnsCalls(cf("GET", routeList, []jsonObject{old}))).DNS()
	records, err := dns.OwnedRouteRecords(testkit.ProviderContext(t), account, zone, appHost, ownerMarker)
	if err != nil || len(records) != 1 || records[0].TTL != 60 || records[0].Intent != intent {
		t.Fatalf("observed route records: %v, %v", records, err)
	}
	dns = newCloudflare(t, nil).DNS()
	if _, err := dns.OwnedRouteRecords(testkit.ProviderContext(t), account, zone, appHost, "foreign"); !errors.Is(err, errcode.DNS001) {
		t.Fatalf("foreign owner accepted: %v", err)
	}
	if err := dns.CheckHostScope(testkit.ProviderContext(t), ports.ProviderAccountRef{}, zone, appHost); !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("foreign account accepted: %v", err)
	}
}
