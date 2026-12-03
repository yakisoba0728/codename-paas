package cli_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTailnetRequiresContractCapabilityBeforeRegistrationOrResume(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		args         []string
	}{
		{"missing", `{}`, []string{"--from-stdin", "--yes", "--no-wait"}},
		{"false", `{"tailnetJoinAvailable":false}`, []string{"--join-operation", appID, "--server-id", projectID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/api/v1/access" {
					t.Errorf("unknown capability triggered %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				reads.Add(1)
				respond(w, 200, tc.status)
			}, map[string]string{"CODENAME_ORG": orgID})
			options.ReadJoinTOTP = func(context.Context) (string, error) {
				t.Fatal("unknown capability requested a TOTP")
				return "", nil
			}
			options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
			got := invoke(t, options, append([]string{"server", "add", "--network", "tailscale"}, tc.args...)...)
			requireStatus(t, got, 2)
			if reads.Load() != 1 || !strings.Contains(got.errout, "E-CLI-001") {
				t.Fatalf("missing capability diagnostic: %+v, status reads %d", got, reads.Load())
			}
		})
	}
}

func TestTailnetContractCapabilityAllowsRegistration(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/access" {
				t.Errorf("unexpected capability request: %s %s", r.Method, r.URL.Path)
			}
			respond(w, 200, `{"tailnetJoinAvailable":true}`)
		case 2:
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/organizations/"+orgID+"/servers/plan" {
				t.Errorf("unexpected registration plan: %s %s", r.Method, r.URL.Path)
			}
			respond(w, 201, `{"metadata":{"uid":"`+appID+`"},"status":{"risk":"change","digest":"`+digest+`"}}`)
		case 3:
			if r.Method != http.MethodPost || r.URL.Path != planPath+"/apply" {
				t.Errorf("unexpected registration apply: %s %s", r.Method, r.URL.Path)
			}
			respond(w, 202, operationJSON("Queued"))
		default:
			t.Error("unexpected network write")
			w.WriteHeader(http.StatusInternalServerError)
		}
	}, map[string]string{"CODENAME_ORG": orgID})
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
	got := invoke(t, options, "server", "add", "--network", "tailscale", "--from-stdin", "--yes", "--no-wait", "-o", "json")
	requireStatus(t, got, 0)
	if calls.Load() != 3 {
		t.Fatalf("registration made %d requests", calls.Load())
	}
}

func TestTailnetDryRunStillReturnsPlan(t *testing.T) {
	var calls atomic.Int32
	options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/api/v1/organizations/"+orgID+"/servers/plan" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		respond(w, 201, `{"kind":"ChangePlan"}`)
	}, map[string]string{"CODENAME_ORG": orgID})
	options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
	got := invoke(t, options, "server", "add", "--network", "tailscale", "--from-stdin", "--dry-run", "-o", "json")
	requireStatus(t, got, 0)
	if calls.Load() != 1 || !strings.Contains(got.out, "ChangePlan") {
		t.Fatalf("unexpected dry run: %+v", got)
	}
}
