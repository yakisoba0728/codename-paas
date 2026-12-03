package tailscale_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	tailnet        = "example.test"
	oauthPath      = "/api/v2/oauth/token"
	keysPath       = "/api/v2/tailnet/" + tailnet + "/keys"
	deviceListPath = "/api/v2/tailnet/" + tailnet + "/devices?fields=all"
	clientID       = "fixtureOAuthID"
	keyID          = "k1234"
	nodeID         = "n1234"
	nodeName       = "server.example.test"
	serverTag      = "tag:codename-server"
)

var enrollment = ports.EnrollmentRef{OperationID: ports.OperationID{7}, NodeID: ports.ID{8}}

func ts(method, path string, status int, result any) exchange {
	return exchange{method: method, path: path, status: status, response: result}
}

func oauth(t *testing.T, scope string) exchange {
	t.Helper()
	step := ts("POST", oauthPath, 200, jsonObject{"access_token": canary, "token_type": "Bearer", "scope": scope})
	step.check = func(req *http.Request) {
		if err := req.ParseForm(); err != nil || req.Form.Get("client_secret") != canary ||
			req.Form.Get("client_id") != clientID || req.Form.Get("scope") != scope ||
			req.Form.Get("grant_type") != "client_credentials" || req.Form.Get("tags") != serverTag {
			t.Error("incorrect Tailscale OAuth form")
		}
	}
	return step
}

func keyCalls(t *testing.T, steps ...exchange) []exchange {
	t.Helper()
	list := ts("GET", keysPath, 200, jsonObject{"keys": []jsonObject{{"id": "existing-key"}}})
	list.check = func(req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+canary {
			t.Error("missing Tailscale OAuth token")
		}
	}
	return append([]exchange{oauth(t, "auth_keys"), list}, steps...)
}

func issue(t *testing.T, tags []string) exchange {
	t.Helper()
	step := ts("POST", keysPath, 200, nil)
	step.check = func(req *http.Request) {
		var input struct {
			ExpirySeconds int64
			Capabilities  struct {
				Devices struct {
					Create struct {
						Reusable, Preauthorized, Ephemeral bool
						Tags                               []string
					}
				}
			}
		}
		readJSON(t, req, &input)
		config := input.Capabilities.Devices.Create
		if input.ExpirySeconds < 1 || input.ExpirySeconds > 600 || config.Reusable || !config.Preauthorized || config.Ephemeral ||
			len(config.Tags) != 1 || config.Tags[0] != serverTag {
			t.Error("expected one-use preauthorized key for the server tag")
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	// A deliberately short provider expiry is independent of fixture scheduling.
	step.response = jsonObject{
		"id": keyID, "key": "tskey-auth-" + canary, "created": now, "expires": now.Add(time.Minute),
		"capabilities": jsonObject{"devices": jsonObject{"create": jsonObject{"preauthorized": true, "tags": tags}}},
	}
	return step
}

func newTailscale(t *testing.T, steps []exchange) *tailscale.Client {
	t.Helper()
	client, err := tailscale.New(replay(t, steps), tailscale.Scope{Account: account, Tailnet: tailnet, ClientID: clientID}, testkit.SyntheticSecret(t, canary))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestTailscaleKeyLifecycle(t *testing.T) {
	revoke := ts("DELETE", keysPath+"/"+keyID, 204, nil)
	steps := keyCalls(t)
	steps = append(steps, keyCalls(t, issue(t, []string{serverTag}))...)
	steps = append(steps, keyCalls(t, revoke)...)
	client := newTailscale(t, steps)
	ctx := testkit.ProviderContext(t)
	report, err := client.CheckAccess(ctx, account, []string{serverTag})
	if err != nil || !report.Verified {
		t.Fatalf("tailnet scope denied: %v", err)
	}
	material, binding, err := client.Issue(ctx, enrollment, []string{serverTag}, time.Now().Add(10*time.Minute))
	if err != nil || material == nil || binding.ID != keyID {
		t.Fatalf("key issuance failed: %v", err)
	}
	testkit.CheckSecretCanary(t, canary, material, binding)
	other := enrollment
	other.NodeID = ports.ID{10}
	verify := func(value []byte) error {
		if string(value) != "tskey-auth-"+canary {
			return errcode.SECRET001
		}
		return nil
	}
	if err := material.Consume(other, verify); !errors.Is(err, ports.ErrJoinMaterialUnavailable) {
		t.Fatal("material was available to another node")
	}
	if err := material.Consume(enrollment, verify); err != nil {
		t.Fatal(err)
	}
	if err := material.Consume(enrollment, verify); !errors.Is(err, ports.ErrJoinMaterialUnavailable) {
		t.Fatal("material was available twice")
	}
	if err := client.Revoke(ctx, enrollment, binding); err != nil {
		t.Fatalf("created key cleanup failed: %v", err)
	}
}

func TestTailscaleInvalidKeyIsRevoked(t *testing.T) {
	steps := keyCalls(t, issue(t, []string{"tag:foreign"}), ts("DELETE", keysPath+"/"+keyID, 204, nil))
	client := newTailscale(t, steps)
	material, binding, err := client.Issue(testkit.ProviderContext(t), enrollment, []string{serverTag}, time.Now().Add(10*time.Minute))
	if material != nil || binding.ID != "" || !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("invalid tagged key escaped: %v", err)
	}
	testkit.CheckSecretCanary(t, canary, err)
}

func TestTailscalePermissionRateLimitAndUnknownWrite(t *testing.T) {
	steps := []exchange{providerFailure("POST", oauthPath, 403), providerFailure("POST", oauthPath, 429)}
	steps = append(steps, keyCalls(t, providerFailure("POST", keysPath, 502))...)
	client := newTailscale(t, steps)
	_, err := client.CheckAccess(testkit.ProviderContext(t), account, []string{"tag:outside"})
	if !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("wrong tag accepted: %v", err)
	}
	_, err = client.CheckAccess(testkit.ProviderContext(t), account, []string{serverTag})
	testkit.CheckProviderFailure(t, err, 403, false, false)
	_, err = client.CheckAccess(testkit.ProviderContext(t), account, []string{serverTag})
	testkit.CheckProviderFailure(t, err, 429, true, false)
	key, err := client.IssueOneOffKey(testkit.ProviderContext(t), enrollment, []string{serverTag}, time.Now().Add(10*time.Minute))
	testkit.CheckProviderFailure(t, err, 502, false, true)
	testkit.CheckSecretCanary(t, canary, key, err)
	if key != nil {
		t.Fatal("uncertain key creation returned material")
	}
}

func TestTailscaleDeviceOwnership(t *testing.T) {
	list := func(tag string) exchange {
		return ts("GET", deviceListPath, 200, jsonObject{"devices": []jsonObject{
			{"nodeId": nodeID, "name": nodeName, "tags": []string{tag}, "addresses": []string{"100.64.0.4"}},
		}})
	}
	steps := []exchange{
		oauth(t, "devices:core:read"), list(serverTag),
		oauth(t, "devices:core"), list("tag:foreign"),
		oauth(t, "devices:core"), list(serverTag), ts("DELETE", "/api/v2/device/"+nodeID, 204, nil),
		ts("GET", deviceListPath, 200, jsonObject{"devices": []jsonObject{}}),
	}
	client := newTailscale(t, steps)
	binding := tailscale.DeviceBinding{Account: account, Enrollment: enrollment, NodeID: nodeID, Name: nodeName}
	device, err := client.LookupDevice(testkit.ProviderContext(t), enrollment, binding)
	if err != nil || device.NodeID != nodeID || len(device.Addresses) != 1 {
		t.Fatalf("device lookup failed: %+v %v", device, err)
	}
	if err := client.DeleteDevice(testkit.ProviderContext(t), enrollment, binding); !errors.Is(err, errcode.PROVIDER001) {
		t.Fatalf("device deletion should reject altered tag: %v", err)
	}
	if err := client.DeleteDevice(testkit.ProviderContext(t), enrollment, binding); err != nil {
		t.Fatal(err)
	}
}

func TestTailscaleRejectsExistingKeyIDOnCreate(t *testing.T) {
	initial := issue(t, []string{"tag:foreign"})
	initial.response.(jsonObject)["id"] = "existing-key"
	client := newTailscale(t, keyCalls(t, initial))
	material, binding, err := client.Issue(testkit.ProviderContext(t), enrollment, []string{serverTag}, time.Now().Add(10*time.Minute))
	testkit.CheckProviderFailure(t, err, 0, false, true)
	if material != nil || binding.ID != "" {
		t.Fatal("existing key ID was attributed to this operation")
	}
	testkit.CheckSecretCanary(t, canary, err)
}

func TestTailscaleRejectsUnexpectedScopeOrMalformedToken(t *testing.T) {
	unexpected := oauth(t, "auth_keys")
	unexpected.response.(jsonObject)["scope"] = "all"
	malformed := oauth(t, "auth_keys")
	malformed.response.(jsonObject)["access_token"] = jsonObject{"value": canary}
	denied := providerFailure("GET", keysPath, 403)
	client := newTailscale(t, []exchange{unexpected, malformed, oauth(t, "auth_keys"), denied})
	for _, code := range []errcode.Code{errcode.PROVIDER001, errcode.SECRET001, errcode.PROVIDER001} {
		report, err := client.CheckAccess(testkit.ProviderContext(t), account, []string{serverTag})
		if report.Verified || !errors.Is(err, code) {
			t.Fatalf("invalid OAuth access accepted: %+v %v", report, err)
		}
		testkit.CheckSecretCanary(t, canary, err)
	}
}

type jsonObject = map[string]any

func providerFailure(method, path string, status int) exchange {
	return ts(method, path, status, jsonObject{"message": canary})
}
