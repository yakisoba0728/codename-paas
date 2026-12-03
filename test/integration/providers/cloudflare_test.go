//go:build integration

package providers_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/domain/providers"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	cfHost       = "api.cloudflare.com"
	cfCredential = "fixture-cloudflare-credential-CANARY"
	cfAccount    = "0123456789abcdef0123456789abcdef"
	cfZone       = "0123456789abcdef0123456789abcdee"
	cfToken      = "0123456789abcdef0123456789abcded"
	cfRecord     = "0123456789abcdef0123456789abcdec"
	cfTunnel     = "12345678-1234-4234-8234-123456789abc"
	zonePath     = "/client/v4/zones/" + cfZone
	tokenPath    = "/client/v4/accounts/" + cfAccount + "/tokens/"
	tunnelPath   = "/client/v4/accounts/" + cfAccount + "/cfd_tunnel"
	dnsPath      = zonePath + "/dns_records"
	dnsQuery     = dnsPath + "?name.exact=app.example.test&per_page=2"
)

var (
	installation = ports.ID{1}
	account      = ports.ProviderAccountRef{2}
	zone         = ports.ZoneRef{3}
	group        = ports.PlacementGroupRef{4}
)

func newCloudflare(t *testing.T, out ports.Egress) *cloudflare.Client {
	t.Helper()
	client, err := cloudflare.New(out, cloudflare.Scope{
		InstallationID: installation, Account: account, AccountID: cfAccount, Zone: zone, ZoneID: cfZone,
	}, secret(t, cfCredential))
	requireOK(t, err)
	return client
}

func cfReply(t *testing.T, uri string, result any) exchange {
	t.Helper()
	return exchange{http.MethodGet, uri, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		reply(t, w, http.StatusOK, map[string]any{"success": true, "result": result})
	}}
}

func cfPolicy(t *testing.T, resource, permission string) []exchange {
	t.Helper()
	return []exchange{
		cfReply(t, tokenPath+"verify", map[string]string{"id": cfToken, "status": "active"}),
		cfReply(t, tokenPath+cfToken, map[string]any{
			"id": cfToken, "status": "active",
			"policies": []any{map[string]any{"effect": "allow",
				"permission_groups": []any{map[string]string{"name": permission}},
				"resources":         map[string]string{resource: "*"},
			}},
		}),
	}
}

func zoneAccess(t *testing.T, resource string) []exchange {
	t.Helper()
	zoneInfo := map[string]any{"id": cfZone, "name": "example.test", "account": map[string]string{"id": cfAccount}}
	return append([]exchange{cfReply(t, zonePath, zoneInfo)}, cfPolicy(t, resource, "DNS Write")...)
}

const zoneResource = "com.cloudflare.api.account.zone." + cfZone

type dnsRecord struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Comment string `json:"comment"`
	Proxied bool   `json:"proxied"`
}

func TestCloudflareDNSReobservesLostWrite(t *testing.T) {
	marker, err := providers.DNSOwnerMarker(installation, ports.ID{5})
	requireOK(t, err)
	record := dnsRecord{ID: cfRecord, Name: "app.example.test", Type: "A", Content: "8.8.4.4", Comment: marker}
	intent := ports.OwnedRecordIntent{Record: ports.ExpectedRecord{
		Zone: zone, Host: ports.Hostname(record.Name), Type: record.Type, Value: record.Content, OwnerMarker: marker,
	}}
	var created atomic.Bool
	create := exchange{http.MethodPost, dnsPath, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		var body dnsRecord
		expected := record
		expected.ID = ""
		if json.NewDecoder(r.Body).Decode(&body) != nil || body != expected {
			t.Error("DNS write differs from the approved record")
		}
		created.Store(true)
		loseResponse(t, w)
	}}
	find := exchange{http.MethodGet, dnsQuery, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, cfCredential)
		records := []dnsRecord{}
		if created.Load() {
			records = append(records, record)
		}
		reply(t, w, http.StatusOK, map[string]any{"success": true, "result": records})
	}}
	steps := append(zoneAccess(t, zoneResource), find, create, find)
	steps = append(steps, zoneAccess(t, zoneResource)...)
	steps = append(steps, find)
	dns := newCloudflare(t, replay(t, cfHost, steps...)).DNS()
	for range 2 {
		got, err := dns.Ensure(testkit.ProviderContext(t), zone, intent)
		requireOK(t, err)
		if got.Ref != cfRecord || got.Created {
			t.Fatal("the single existing record was not reconciled by observation")
		}
	}
}

func TestCloudflareDNSRejectsForeignScopeAndOwnership(t *testing.T) {
	t.Run("foreign-zone", func(t *testing.T) {
		dns := newCloudflare(t, replay(t, cfHost, zoneAccess(t, zoneResource+"0")...)).DNS()
		report, err := dns.CheckAccess(testkit.ProviderContext(t), account, zone)
		if !errors.Is(err, errcode.PROVIDER001) || report.Verified {
			t.Fatal("DNS credentials for a different zone authorized this zone")
		}
	})
	t.Run("foreign-record", func(t *testing.T) {
		marker, err := providers.DNSOwnerMarker(installation, ports.ID{5})
		requireOK(t, err)
		foreign := dnsRecord{ID: cfRecord, Name: "app.example.test", Type: "A", Content: "8.8.4.4", Comment: "foreign owner"}
		steps := append(zoneAccess(t, zoneResource), cfReply(t, dnsQuery, []dnsRecord{foreign}))
		dns := newCloudflare(t, replay(t, cfHost, steps...)).DNS()
		err = dns.DeleteOwned(testkit.ProviderContext(t), zone, cfRecord, ports.ExpectedRecord{
			Zone: zone, Host: ports.Hostname(foreign.Name), Type: foreign.Type, Value: foreign.Content, OwnerMarker: marker,
		})
		if !errors.Is(err, errcode.DNS001) {
			t.Fatal("DNS delete did not reject the foreign record")
		}
	})
}

func TestCloudflareRetriesAndRetryAfter(t *testing.T) {
	for _, check := range []struct {
		name   string
		status int
		delay  time.Duration
	}{
		{"rate-limit", http.StatusTooManyRequests, 4 * time.Second},
		{"unavailable", http.StatusServiceUnavailable, 7 * time.Second},
	} {
		t.Run(check.name, func(t *testing.T) {
			fail := exchange{http.MethodGet, zonePath, func(w http.ResponseWriter, r *http.Request) {
				checkBearer(t, r, cfCredential)
				w.Header().Set("Retry-After", strings.TrimSuffix(check.delay.String(), "s"))
				reply(t, w, check.status, map[string]any{"success": false, "errors": []string{cfCredential}})
			}}
			dns := newCloudflare(t, replay(t, cfHost, append([]exchange{fail}, zoneAccess(t, zoneResource)...)...)).DNS()
			report, err := dns.CheckAccess(testkit.ProviderContext(t), account, zone)
			assertFailure(t, err, check.status, true, false, check.delay)
			assertNoCanaries(t, []string{cfCredential}, err, secret(t, cfCredential), report)
			report, err = dns.CheckAccess(testkit.ProviderContext(t), account, zone)
			requireOK(t, err)
			if !report.Verified {
				t.Fatal("retry did not verify DNS permissions")
			}
		})
	}
}

func TestCloudflareDNSWriteRequiresSendApproval(t *testing.T) {
	marker, err := providers.DNSOwnerMarker(installation, ports.ID{5})
	requireOK(t, err)
	intent := ports.OwnedRecordIntent{Record: ports.ExpectedRecord{
		Zone: zone, Host: "app.example.test", Type: "A", Value: "8.8.4.4", OwnerMarker: marker,
	}}
	dns := newCloudflare(t, replay(t, cfHost, append(zoneAccess(t, zoneResource), cfReply(t, dnsQuery, []dnsRecord{}))...)).DNS()
	if _, err := dns.Ensure(t.Context(), zone, intent); !errors.Is(err, ports.ProviderSendBlocked{}) {
		t.Fatalf("DNS write without send approval returned %v", err)
	}
}

func TestCloudflareBlockedAfterPatchRemainsUncertain(t *testing.T) {
	approved := approval("connector")
	approved.AttemptStartedAt = time.Now()
	approved.ExpiresAt = approved.AttemptStartedAt.Add(time.Hour)
	var sent bool
	approved.CheckSend = func(context.Context) (time.Time, error) {
		if sent {
			return time.Time{}, ports.ProviderSendBlocked{PreviouslySent: true}
		}
		sent = true
		return time.Now().Add(time.Second), nil
	}
	steps := append(cloudflareTunnel(t), (&rotationFixture{}).patch(t, false))
	client := newCloudflare(t, replay(t, cfHost, steps...))
	tunnel, err := client.Tunnel(connectorBinding(), cloudflare.Rotation{
		Step: approved.Step, Previous: ports.SecretVersionRef{SecretID: approved.Version.SecretID, VersionID: approved.Previous, Purpose: "connector"},
		Secret: secret(t, strings.Repeat("r", 32)),
		Accept: func(context.Context, ports.ApprovedStepRef, secretvalue.Value) (ports.SecretVersionRef, error) {
			t.Error("blocked token read reached intake")
			return ports.SecretVersionRef{}, errcode.SECRET001
		},
	})
	requireOK(t, err)
	_, err = tunnel.Rotate(ports.WithProviderSend(t.Context(), approved.CheckSend), connectorBinding().Ref, approved.Step)
	var blocked ports.ProviderSendBlocked
	if !errors.As(err, &blocked) || !blocked.OutcomeUnknown() {
		t.Fatalf("write followed by a blocked token read must remain uncertain: %v", err)
	}
}
