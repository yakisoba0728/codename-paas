//go:build integration

package providers_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
)

const (
	tsHost      = "api.tailscale.com"
	oauthPath   = "/api/v2/oauth/token"
	keysPath    = "/api/v2/tailnet/join.example.test/keys"
	oauthSecret = "fixture-oauth-client-CANARY/+"
	accessToken = "fixture-oauth-access-CANARY"
	joinKey     = "tskey-auth-fixture-join-CANARY"
	joinKeyID   = "fixture-key-id"
	serverTag   = "tag:codename-server"
)

var tags = ports.TagSet{serverTag}

func newTailscale(t *testing.T, out ports.Egress) *tailscale.Client {
	t.Helper()
	client, err := tailscale.New(out, tailscale.Scope{
		Account: account, Tailnet: "join.example.test", ClientID: "fixture-client",
	}, secret(t, oauthSecret))
	requireOK(t, err)
	return client
}

func oauth(t *testing.T) exchange {
	t.Helper()
	return exchange{http.MethodPost, oauthPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" ||
			r.ParseForm() != nil || r.PostForm.Get("client_id") != "fixture-client" ||
			r.PostForm.Get("client_secret") != oauthSecret || r.PostForm.Get("scope") != "auth_keys" ||
			r.PostForm.Get("tags") != serverTag || r.PostForm.Get("grant_type") != "client_credentials" {
			t.Error("OAuth request differs from the approved client, scopes or tag")
		}
		reply(t, w, http.StatusOK, map[string]string{"token_type": "Bearer", "access_token": accessToken, "scope": "auth_keys"})
	}}
}

func listKeys(t *testing.T) exchange {
	t.Helper()
	return exchange{http.MethodGet, keysPath, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, accessToken)
		reply(t, w, http.StatusOK, map[string][]string{"keys": {}})
	}}
}

type joinRequest struct {
	Capabilities struct {
		Devices struct {
			Create struct {
				Reusable      bool
				Preauthorized bool
				Ephemeral     bool
				Tags          []string
			}
		}
	}
	ExpirySeconds int64
}

func issueKey(t *testing.T, reusable bool, abort func(http.ResponseWriter)) exchange {
	t.Helper()
	return exchange{http.MethodPost, keysPath, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, accessToken)
		var body joinRequest
		caps := &body.Capabilities.Devices.Create
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.ExpirySeconds <= 0 || body.ExpirySeconds > 600 ||
			caps.Reusable || caps.Ephemeral || !caps.Preauthorized || len(caps.Tags) != 1 || caps.Tags[0] != serverTag {
			t.Error("join request violated the approved one-off key contract")
		}
		if abort != nil {
			abort(w)
			return
		}
		caps.Reusable = reusable
		now := time.Now().UTC()
		reply(t, w, http.StatusOK, map[string]any{
			"id": joinKeyID, "key": joinKey, "capabilities": body.Capabilities,
			"created": now, "expires": now.Add(time.Duration(body.ExpirySeconds) * time.Second),
		})
	}}
}

func TestTailscaleKeyBoundToEnrollment(t *testing.T) {
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), issueKey(t, false, nil)))
	ref := ports.EnrollmentRef{OperationID: ports.OperationID{6}, NodeID: ports.ID{7}}
	value, binding, err := client.Issue(testkit.ProviderContext(t), ref, tags, time.Now().Add(10*time.Minute))
	requireOK(t, err)
	if binding.Enrollment != ref || binding.Account != account || binding.ID != joinKeyID {
		t.Fatal("key binding differs from the approved enrollment")
	}
	wrong := ref
	wrong.NodeID[0]++
	if err := value.Consume(wrong, func([]byte) error { t.Error("key opened for another node"); return nil }); !errors.Is(err, ports.ErrJoinMaterialUnavailable) {
		t.Fatal("cross-enrollment delivery was accepted")
	}
	requireOK(t, value.Consume(ref, func(raw []byte) error {
		if string(raw) != joinKey {
			t.Error("enrollment opened a different key")
		}
		return nil
	}))
	if err := value.Consume(ref, func([]byte) error { t.Error("key replayed"); return nil }); !errors.Is(err, ports.ErrJoinMaterialUnavailable) {
		t.Fatal("one-off material was reusable")
	}
	assertNoCanaries(t, []string{oauthSecret, accessToken, joinKey}, client, value, binding)
}

func TestTailscaleRevokesOverprivilegedKey(t *testing.T) {
	revoke := exchange{http.MethodDelete, keysPath + "/" + joinKeyID, func(w http.ResponseWriter, r *http.Request) {
		checkBearer(t, r, accessToken)
		w.WriteHeader(http.StatusNoContent)
	}}
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), issueKey(t, true, nil), revoke))
	value, _, err := client.Issue(testkit.ProviderContext(t), ports.EnrollmentRef{OperationID: ports.OperationID{6}, NodeID: ports.ID{7}},
		tags, time.Now().Add(10*time.Minute))
	if value != nil || err == nil {
		t.Fatal("reusable tailnet key reached delivery")
	}
	assertNoCanaries(t, []string{oauthSecret, accessToken, joinKey}, err)
}

func TestTailscaleRetriesAndRetryAfter(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			throttle := exchange{http.MethodGet, keysPath, func(w http.ResponseWriter, r *http.Request) {
				checkBearer(t, r, accessToken)
				w.Header().Set("Retry-After", "6")
				reply(t, w, status, map[string]string{"message": accessToken + " " + oauthSecret})
			}}
			client := newTailscale(t, replay(t, tsHost, oauth(t), throttle, oauth(t), listKeys(t)))
			_, err := client.CheckAccess(testkit.ProviderContext(t), account, tags)
			assertFailure(t, err, status, true, false, 6*time.Second)
			assertNoCanaries(t, []string{oauthSecret, accessToken}, err)
			report, err := client.CheckAccess(testkit.ProviderContext(t), account, tags)
			requireOK(t, err)
			if !report.Verified {
				t.Fatal("retry did not confirm tailnet access")
			}
		})
	}
}

func TestTailscaleDoesNotRepeatUnconfirmedMint(t *testing.T) {
	for _, status := range []int{0, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			mint := issueKey(t, false, func(w http.ResponseWriter) {
				if status == 0 {
					loseResponse(t, w)
					return
				}
				reply(t, w, status, map[string]string{"message": joinKey})
			})
			client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t), mint))
			value, _, err := client.Issue(testkit.ProviderContext(t), ports.EnrollmentRef{OperationID: ports.OperationID{6}, NodeID: ports.ID{7}},
				tags, time.Now().Add(10*time.Minute))
			if value != nil {
				t.Fatal("unconfirmed mint returned key material")
			}
			assertFailure(t, err, status, false, true, 0)
			assertNoCanaries(t, []string{oauthSecret, accessToken, joinKey}, err)
		})
	}
}

func TestTailscaleMintRequiresSendApproval(t *testing.T) {
	client := newTailscale(t, replay(t, tsHost, oauth(t), listKeys(t)))
	_, _, err := client.Issue(t.Context(), ports.EnrollmentRef{OperationID: ports.OperationID{6}, NodeID: ports.ID{7}},
		tags, time.Now().Add(time.Minute))
	if !errors.Is(err, ports.ProviderSendBlocked{}) {
		t.Fatalf("mint without send approval returned %v", err)
	}
}
