package cloudflare_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	api         = "/client/v4"
	accountID   = "10300000000000000000000000000001"
	zoneID      = "10300000000000000000000000000002"
	tokenID     = "10300000000000000000000000000003"
	recordID    = "10300000000000000000000000000004"
	tunnelID    = "10300000-0000-4000-8000-000000000005"
	accountPath = api + "/accounts/" + accountID
	zonePath    = api + "/zones/" + zoneID
	tunnelsPath = accountPath + "/cfd_tunnel"
	tunnelPath  = tunnelsPath + "/" + tunnelID
	dnsPath     = zonePath + "/dns_records"
	appHost     = "app.example.test"
	dnsList     = dnsPath + "?name.exact=" + appHost + "&per_page=2"
)

type jsonObject = map[string]any

func cf(method, path string, result any) exchange {
	return exchange{method: method, path: path, status: 200, response: jsonObject{"success": true, "result": result}}
}

func providerFailure(method, path string, status int) exchange {
	return exchange{method: method, path: path, status: status, response: jsonObject{"message": canary}}
}

func policy(resource, permission string) []exchange {
	return []exchange{
		cf("GET", accountPath+"/tokens/verify", jsonObject{"id": tokenID, "status": "active"}),
		cf("GET", accountPath+"/tokens/"+tokenID, jsonObject{
			"id": tokenID, "status": "active",
			"policies": []jsonObject{{
				"effect": "allow", "resources": jsonObject{resource: "*"},
				"permission_groups": []jsonObject{{"name": permission}},
			}},
		}),
	}
}

func zonePolicy(permission string) []exchange {
	zoneProof := cf("GET", zonePath, jsonObject{"id": zoneID, "name": "example.test", "account": jsonObject{"id": accountID}})
	return append([]exchange{zoneProof}, policy("com.cloudflare.api.account.zone."+zoneID, permission)...)
}

func tunnelPolicy() []exchange {
	return policy("com.cloudflare.api.account."+accountID, "Cloudflare Tunnel Write")
}

func newCloudflare(t *testing.T, steps []exchange) *cloudflare.Client {
	t.Helper()
	client, err := cloudflare.New(replay(t, steps), cloudflare.Scope{InstallationID: installation, Account: account, Zone: zone, AccountID: accountID, ZoneID: zoneID}, testkit.SyntheticSecret(t, canary))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

const ownerMarker = "codename:02000000:05000000-0000-0000-0000-000000000000"

func dnsIntent(value string) ports.OwnedRecordIntent {
	return ports.OwnedRecordIntent{Record: ports.ExpectedRecord{
		Zone: zone, Host: appHost, Type: "A", Value: value, OwnerMarker: ownerMarker,
	}}
}

func wireRecord(intent ports.OwnedRecordIntent) jsonObject {
	return jsonObject{"id": recordID, "name": intent.Record.Host, "type": intent.Record.Type, "content": intent.Record.Value,
		"comment": intent.Record.OwnerMarker, "proxied": intent.Proxy}
}

func dnsCalls(steps ...exchange) []exchange {
	return append(zonePolicy("DNS Write"), steps...)
}

func TestCloudflareDNSLifecycle(t *testing.T) {
	ctx := testkit.ProviderContext(t)
	initial := dnsIntent("1.1.1.1")
	updated := dnsIntent("8.8.8.8")
	create := cf("POST", dnsPath, wireRecord(initial))
	create.check = func(req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+canary {
			t.Error("missing Cloudflare authentication")
		}
		var body jsonObject
		readJSON(t, req, &body)
		if body["comment"] != initial.Record.OwnerMarker || body["content"] != initial.Record.Value || body["id"] != nil {
			t.Error("invalid DNS creation payload")
		}
	}
	steps := dnsCalls(cf("GET", dnsList, []jsonObject{}), create)
	steps = append(steps, dnsCalls(cf("GET", dnsList, []jsonObject{wireRecord(initial)}))...)
	steps = append(steps, dnsCalls(cf("GET", dnsList, []jsonObject{wireRecord(initial)}),
		cf("PATCH", dnsPath+"/"+recordID, wireRecord(updated)))...)
	steps = append(steps, dnsCalls(cf("GET", dnsList, []jsonObject{wireRecord(updated)}),
		cf("DELETE", dnsPath+"/"+recordID, jsonObject{"id": recordID}), cf("GET", dnsList, []jsonObject{}))...)
	dns := newCloudflare(t, steps).DNS()

	receipt, err := dns.Ensure(ctx, zone, initial)
	if err != nil || !receipt.Created || receipt.Ref != recordID {
		t.Fatalf("DNS create failed: %+v %v", receipt, err)
	}
	previous, err := dns.Lookup(ctx, zone, appHost)
	if err != nil || previous.Record != initial.Record {
		t.Fatalf("DNS lookup failed: %+v %v", previous, err)
	}
	if err := dns.UpdateOwned(ctx, previous, updated); err != nil {
		t.Fatal(err)
	}
	if err := dns.DeleteOwned(ctx, zone, receipt.Ref, updated.Record); err != nil {
		t.Fatal(err)
	}
}

func TestCloudflareDNSOwnership(t *testing.T) {
	for _, marker := range []string{"", "outside-owner"} {
		t.Run(marker, func(t *testing.T) {
			intent := dnsIntent("1.1.1.1")
			foreign := wireRecord(intent)
			foreign["comment"] = marker
			list := cf("GET", dnsList, []jsonObject{foreign})
			dns := newCloudflare(t, append(dnsCalls(list), dnsCalls(list)...)).DNS()
			if _, err := dns.Reconcile(testkit.ProviderContext(t), zone, intent); !errors.Is(err, errcode.DNS001) {
				t.Fatalf("ownership conflict expected: %v", err)
			}
			if err := dns.DeleteOwned(testkit.ProviderContext(t), zone, recordID, intent.Record); !errors.Is(err, errcode.DNS001) {
				t.Fatalf("ownership conflict expected: %v", err)
			}
		})
	}
}

func TestCloudflareLostDNSResponse(t *testing.T) {
	intent := dnsIntent("1.1.1.1")
	list := cf("GET", dnsList, []jsonObject{wireRecord(intent)})
	steps := dnsCalls(cf("GET", dnsList, []jsonObject{}), providerFailure("POST", dnsPath, 502), list)
	steps = append(steps, dnsCalls(list, providerFailure("DELETE", dnsPath+"/"+recordID, 502), list)...)
	dns := newCloudflare(t, steps).DNS()
	ref, err := dns.Ensure(testkit.ProviderContext(t), zone, intent)
	if err != nil || ref.Created || ref.Ref != recordID {
		t.Fatalf("expected reobserved DNS, without creation proof: %+v %v", ref, err)
	}
	err = dns.DeleteOwned(testkit.ProviderContext(t), zone, recordID, intent.Record)
	testkit.CheckProviderFailure(t, err, 502, true, true)
	testkit.CheckSecretCanary(t, canary, err)
}

func TestCloudflareScopeAndRateLimit(t *testing.T) {
	steps := zonePolicy("DNS Read")
	steps = append(steps, providerFailure("GET", zonePath, 403), providerFailure("GET", zonePath, 429))
	dns := newCloudflare(t, steps).DNS()
	report, err := dns.CheckScope(testkit.ProviderContext(t), account, zone)
	if !errors.Is(err, errcode.PROVIDER001) || !report.Unconfirmed {
		t.Fatalf("unconfirmed scope accepted: %+v %v", report, err)
	}
	_, err = dns.CheckAccess(testkit.ProviderContext(t), account, zone)
	testkit.CheckProviderFailure(t, err, 403, false, false)
	if !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("expected permission error: %v", err)
	}
	_, err = dns.CheckAccess(testkit.ProviderContext(t), account, zone)
	testkit.CheckProviderFailure(t, err, 429, true, false)
	testkit.CheckSecretCanary(t, canary, err)
}

func TestCloudflareTunnelLifecycle(t *testing.T) {
	target := netip.MustParseAddrPort("10.10.0.2:8080")
	challenge := netip.MustParseAddrPort("10.10.0.3:8080")
	const challengePath = `^/\.well-known/acme-challenge/[A-Za-z0-9_-]+$`
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare", "deleted_at": nil}
	read := cf("GET", tunnelPath, remote)
	desired := []jsonObject{
		{"hostname": appHost, "service": "http://10.10.0.3:8080", "path": challengePath},
		{"hostname": appHost, "service": "http://10.10.0.2:8080"}, {"service": "http_status:404"},
	}
	config := func(version int, ingress []jsonObject) jsonObject {
		return jsonObject{"tunnel_id": tunnelID, "source": "cloudflare", "version": version, "config": jsonObject{"ingress": ingress}}
	}
	write := cf("PUT", tunnelPath+"/configurations", config(1, desired))
	write.check = func(req *http.Request) {
		var body struct {
			Config struct {
				Ingress []struct{ Hostname, Service, Path string }
			}
		}
		readJSON(t, req, &body)
		rules := body.Config.Ingress
		if len(rules) != 3 || rules[0].Hostname != appHost || rules[0].Service != "http://"+challenge.String() ||
			rules[0].Path != challengePath || rules[1].Hostname != appHost || rules[1].Service != "http://"+target.String() ||
			rules[1].Path != "" || rules[2].Service != "http_status:404" {
			t.Error("expected a constrained HTTP-01 path ahead of the existing route and catch-all ingress")
		}
	}
	steps := append(tunnelPolicy(), cf("GET", tunnelsPath+"?is_deleted=false&name="+name, []jsonObject{}), cf("POST", tunnelsPath, remote))
	owned := func(ops ...exchange) {
		steps = append(steps, tunnelPolicy()...)
		steps = append(steps, read)
		steps = append(steps, ops...)
	}
	owned(cf("GET", tunnelPath+"/configurations", config(0, []jsonObject{})), write)
	owned(cf("GET", tunnelPath+"/connections", []jsonObject{{"id": tunnelID, "conns": []jsonObject{{"client_id": tunnelID, "origin_ip": "10.10.0.2"}}}}))
	patch := cf("PATCH", tunnelPath, remote)
	rawSecret := "fixture-secret-CANARY-1234567890"
	patch.check = func(req *http.Request) {
		var body map[string]string
		readJSON(t, req, &body)
		if body["tunnel_secret"] != base64.StdEncoding.EncodeToString([]byte(rawSecret)) {
			t.Error("invalid connector-secret rotation payload")
		}
	}
	encoded := connectorToken(t, tunnelID, rawSecret)
	owned(patch, cf("GET", tunnelPath+"/token", encoded))
	owned(cf("DELETE", tunnelPath, remote))
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, providerFailure("GET", tunnelPath, 404))
	adapter := newCloudflare(t, steps)
	step := ports.ApprovedStepRef{Key: ports.StepKey{HolderID: ports.ID{8}}}
	previous := ports.SecretVersionRef{SecretID: ports.ID{6}, VersionID: ports.ID{7}, Purpose: "connector"}
	current := previous
	current.VersionID = ports.ID{8}
	rotation := cloudflare.Rotation{Step: step, Previous: previous, Secret: testkit.SyntheticSecret(t, rawSecret),
		Accept: func(_ context.Context, got ports.ApprovedStepRef, token secretvalue.Value) (ports.SecretVersionRef, error) {
			testkit.CheckSecretCanary(t, canary, token)
			if got != step {
				return ports.SecretVersionRef{}, errcode.SECRET001
			}
			return current, token.Reveal(func(raw []byte) error {
				if string(raw) != encoded {
					return errcode.SECRET001
				}
				return nil
			})
		}}
	tunnel, err := adapter.Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner, Routes: []cloudflare.IngressRoute{{Host: appHost, Target: target, HTTP01Target: challenge}}}, rotation)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := tunnel.EnsureBound(testkit.ProviderContext(t), group, ports.OwnedTunnelIntent{Owner: owner, Account: account})
	if err != nil || !ref.Created || ref.Ref != tunnelID {
		t.Fatalf("tunnel create failed: %+v %v", ref, err)
	}
	receipt, err := tunnel.ApplyIngress(testkit.ProviderContext(t), ref.Ref, ports.IngressIntent{Host: appHost, Target: target, HTTP01Target: challenge})
	if err != nil || receipt.Version != 1 {
		t.Fatalf("ingress apply failed: %+v %v", receipt, err)
	}
	observation, err := tunnel.Observe(testkit.ProviderContext(t), ref.Ref)
	if err != nil || !observation.Connected {
		t.Fatalf("connector observation failed: %+v %v", observation, err)
	}
	evidence, err := tunnel.Rotate(testkit.ProviderContext(t), ref.Ref, step)
	if err != nil || evidence.Current != current || evidence.Previous != previous {
		t.Fatalf("rotation failed: %+v %v", evidence, err)
	}
	testkit.CheckSecretCanary(t, canary, evidence, err)
	if err := tunnel.DeleteOwned(testkit.ProviderContext(t), ref.Ref, owner); err != nil {
		t.Fatal(err)
	}
}

func connectorToken(t *testing.T, tunnel, secret string) string {
	t.Helper()
	token, err := json.Marshal(jsonObject{"a": accountID, "t": tunnel, "s": []byte(secret)})
	if err != nil {
		t.Fatal("failed to generate test token")
	}
	return base64.StdEncoding.EncodeToString(token)
}

func TestCloudflareScopeRejectsForeignZone(t *testing.T) {
	steps := []exchange{cf("GET", zonePath, jsonObject{
		"id": zoneID, "name": "example.test", "account": jsonObject{"id": tokenID},
	})}
	dns := newCloudflare(t, steps).DNS()
	intent := dnsIntent("1.1.1.1")
	foreign := intent
	foreign.Record.OwnerMarker = "codename:0a000000:05000000-0000-0000-0000-000000000000"
	if _, err := dns.Ensure(testkit.ProviderContext(t), zone, foreign); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("another installation marker accepted: %v", err)
	}
	if _, err := dns.Ensure(testkit.ProviderContext(t), zone, intent); !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("foreign zone accepted: %v", err)
	}
}

func TestCloudflareTunnelCollisionAndStoredRef(t *testing.T) {
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare", "deleted_at": nil}
	steps := append(tunnelPolicy(), cf("GET", tunnelsPath+"?is_deleted=false&per_page=1", []jsonObject{remote}))
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, cf("GET", tunnelsPath+"?is_deleted=false&name="+name, []jsonObject{remote}))
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, cf("GET", tunnelPath, remote))
	adapter := newCloudflare(t, steps)
	binding := cloudflare.TunnelBinding{Group: group, Owner: owner}
	intent := ports.OwnedTunnelIntent{Owner: owner, Account: account}
	tunnel, err := adapter.Tunnel(binding, cloudflare.Rotation{})
	if err != nil {
		t.Fatal(err)
	}
	report, err := tunnel.CheckAccess(testkit.ProviderContext(t), account)
	if err != nil || !report.Verified {
		t.Fatalf("tunnel scope denied: %v", err)
	}
	if _, err := tunnel.Ensure(testkit.ProviderContext(t), group, intent); !errors.Is(err, errcode.TUN001) {
		t.Fatalf("unowned name collision accepted: %v", err)
	}
	binding.Ref = tunnelID
	reopened, err := adapter.Tunnel(binding, cloudflare.Rotation{})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := reopened.EnsureBound(testkit.ProviderContext(t), group, intent)
	if err != nil || receipt.Created || receipt.Ref != tunnelID {
		t.Fatalf("stored remote ref verification failed: %+v %v", receipt, err)
	}
}

func TestCloudflareDNSFailureAllowsCreatedTunnelCleanup(t *testing.T) {
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare"}
	intent := dnsIntent(tunnelID + ".cfargotunnel.com")
	intent.Record.Type, intent.Proxy = "CNAME", true
	steps := append(tunnelPolicy(), cf("GET", tunnelsPath+"?is_deleted=false&name="+name, []jsonObject{}), cf("POST", tunnelsPath, remote))
	steps = append(steps, dnsCalls(cf("GET", dnsList, []jsonObject{}), providerFailure("POST", dnsPath, 403))...)
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, cf("GET", tunnelPath, remote), cf("DELETE", tunnelPath, remote))
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, providerFailure("GET", tunnelPath, 404))
	adapter := newCloudflare(t, steps)
	tunnel, err := adapter.Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner}, cloudflare.Rotation{})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := tunnel.EnsureBound(testkit.ProviderContext(t), group, ports.OwnedTunnelIntent{Owner: owner, Account: account})
	if err != nil || !receipt.Created {
		t.Fatalf("expected a newly created tunnel: %+v %v", receipt, err)
	}
	_, err = adapter.DNS().Ensure(testkit.ProviderContext(t), zone, intent)
	if !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("expected DNS permission error: %v", err)
	}
	if err := tunnel.DeleteOwned(testkit.ProviderContext(t), receipt.Ref, owner); err != nil {
		t.Fatalf("created tunnel cleanup failed: %v", err)
	}
	testkit.CheckSecretCanary(t, canary, err)
}

func TestCloudflareReobservesLostIngressWrite(t *testing.T) {
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	target := netip.MustParseAddrPort("10.10.0.2:8080")
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare"}
	path := tunnelPath + "/configurations"
	desired := []jsonObject{{"hostname": appHost, "service": "http://10.10.0.2:8080"}, {"service": "http_status:404"}}
	config := cf("GET", path, jsonObject{"tunnel_id": tunnelID, "source": "cloudflare", "version": 1,
		"config": jsonObject{"ingress": desired}})
	steps := append(tunnelPolicy(), cf("GET", tunnelPath, remote), providerFailure("GET", path, 404))
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, cf("GET", tunnelPath, remote), providerFailure("GET", path, 404),
		providerFailure("PUT", path, 502), config)
	steps = append(steps, tunnelPolicy()...)
	steps = append(steps, cf("GET", tunnelPath, remote), config)
	adapter := newCloudflare(t, steps)
	tunnel, err := adapter.Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner, Ref: tunnelID,
		Routes: []cloudflare.IngressRoute{{Host: appHost, Target: target}}}, cloudflare.Rotation{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tunnel.ApplyIngress(testkit.ProviderContext(t), tunnelID, ports.IngressIntent{Host: appHost, Target: netip.MustParseAddrPort("10.10.0.3:8080")}); !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("unapproved ingress target accepted: %v", err)
	}
	if _, err := tunnel.ApplyIngress(t.Context(), tunnelID, ports.IngressIntent{Host: appHost, Target: target}); !errors.Is(err, ports.ProviderSendBlocked{}) {
		t.Fatalf("ingress without send approval returned %v", err)
	}
	for range 2 {
		receipt, err := tunnel.ApplyIngress(testkit.ProviderContext(t), tunnelID, ports.IngressIntent{Host: appHost, Target: target})
		if err != nil || receipt.Version != 1 {
			t.Fatalf("approved ingress could not be reobserved: %+v %v", receipt, err)
		}
	}
}

func TestCloudflareRotationRejectsStaleToken(t *testing.T) {
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare"}
	oldToken := connectorToken(t, tunnelID, "fixture-secret-CANARY-0987654321")
	newSecret := testkit.SyntheticSecret(t, "fixture-secret-CANARY-1234567890")
	steps := append(tunnelPolicy(), cf("GET", tunnelPath, remote), cf("PATCH", tunnelPath, remote), cf("GET", tunnelPath+"/token", oldToken))
	step := ports.ApprovedStepRef{Key: ports.StepKey{HolderID: ports.ID{8}}}
	rotation := cloudflare.Rotation{
		Step: step, Previous: ports.SecretVersionRef{SecretID: ports.ID{6}, VersionID: ports.ID{7}, Purpose: "connector"}, Secret: newSecret,
		Accept: func(context.Context, ports.ApprovedStepRef, secretvalue.Value) (ports.SecretVersionRef, error) {
			t.Error("stale connector token reached the sealing sink")
			return ports.SecretVersionRef{}, nil
		},
	}
	tunnel, err := newCloudflare(t, steps).Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner, Ref: tunnelID}, rotation)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tunnel.Rotate(testkit.ProviderContext(t), tunnelID, step)
	if !errors.Is(err, errcode.TUN001) {
		t.Fatalf("stale connector token accepted: %v", err)
	}
	testkit.CheckSecretCanary(t, canary, err)
}

func TestCloudflareInitialConnectorTokenRedactsIntakeError(t *testing.T) {
	owner := ports.OwnerProof{InstallationID: installation, Marker: "fixture-owner"}
	name := "codename-" + installation.String() + "-" + ports.ID(group).String()
	remote := jsonObject{"id": tunnelID, "name": name, "account_tag": accountID, "config_src": "cloudflare"}
	encoded := connectorToken(t, tunnelID, "fixture-secret-CANARY-1234567890")
	steps := append(tunnelPolicy(), cf("GET", tunnelPath, remote), cf("GET", tunnelPath+"/token", encoded))
	tunnel, err := newCloudflare(t, steps).Tunnel(cloudflare.TunnelBinding{Group: group, Owner: owner, Ref: tunnelID}, cloudflare.Rotation{})
	if err != nil {
		t.Fatal(err)
	}
	err = tunnel.WithConnectorToken(testkit.ProviderContext(t), tunnelID, func(value secretvalue.Value) error {
		testkit.CheckSecretCanary(t, canary, value)
		return value.Reveal(func(raw []byte) error {
			if string(raw) != encoded {
				t.Error("sealing sink received another token")
			}
			return errors.New(canary)
		})
	})
	if !errors.Is(err, errcode.SECRET001) {
		t.Fatalf("expected sanitized intake failure: %v", err)
	}
	testkit.CheckSecretCanary(t, canary, err)
}

func TestCloudflareRejectsMalformedDNSResponse(t *testing.T) {
	malformed := exchange{method: "GET", path: dnsList, status: 200, response: canary}
	dns := newCloudflare(t, dnsCalls(malformed)).DNS()
	state, err := dns.Lookup(testkit.ProviderContext(t), zone, appHost)
	testkit.CheckProviderFailure(t, err, 200, false, false)
	testkit.CheckSecretCanary(t, canary, state, err)
}

func TestCloudflareUpdateRequiresPreviousValue(t *testing.T) {
	current := dnsIntent("1.1.1.1")
	previous := dnsIntent("9.9.9.9")
	desired := dnsIntent("8.8.8.8")
	dns := newCloudflare(t, dnsCalls(cf("GET", dnsList, []jsonObject{wireRecord(current)}))).DNS()
	err := dns.UpdateOwned(testkit.ProviderContext(t), ports.ProviderRecordState{Ref: recordID, Record: previous.Record}, desired)
	if !errors.Is(err, errcode.DNS001) {
		t.Fatalf("stale value permitted overwrite: %v", err)
	}
}
