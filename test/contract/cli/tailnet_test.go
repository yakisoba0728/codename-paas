package cli_test

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
)

func TestTailnetRequiresContractCapabilityBeforeRegistrationOrResume(t *testing.T) {
	for _, args := range [][]string{
		{"--from-stdin", "--yes", "--no-wait"},
		{"--join-operation", appID, "--server-id", projectID},
	} {
		options := optionsFor(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("unknown capability triggered a network request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}, map[string]string{"CODENAME_ORG": orgID})
		options.NewClient = func(context.Context, cli.Connection) (client.ClientInterface, error) {
			t.Fatal("unknown capability opened a transport")
			return nil, nil
		}
		options.ReadJoinTOTP = func(context.Context) (string, error) {
			t.Fatal("unknown capability requested a TOTP")
			return "", nil
		}
		options.Stdin = strings.NewReader(`{"name":"test-server","spec":{"network":{"provider":"tailscale"}}}`)
		got := invoke(t, options, append([]string{"server", "add", "--network", "tailscale"}, args...)...)
		requireStatus(t, got, 2)
		if !strings.Contains(got.errout, "E-CLI-001") {
			t.Fatalf("missing capability diagnostic: %+v", got)
		}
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
