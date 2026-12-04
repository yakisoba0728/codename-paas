// Package ch17fixture serves the private lab's Cloudflare account API fixture.
package ch17fixture

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	accountID = "123456789012345678901234567890ab"
	foreignID = "abcde1234512345678901234567890ab"
	zoneID    = "abcdefabcdefabcdefabcdefabcdefab"
	tokenID   = "12341234123412341234123412341234"

	accountPath = "/client/v4/accounts/" + accountID
	verifyPath  = accountPath + "/tokens/verify"
	policyPath  = accountPath + "/tokens/" + tokenID
	tunnelPath  = accountPath + "/cfd_tunnel"
	zonePath    = "/client/v4/zones/" + zoneID
	probePath   = "/reserved-follow-up"
)

type fixture struct {
	credential []byte
	mu         sync.Mutex
	tunnels    map[string]map[string]string
}

type call struct {
	At         time.Time
	Kind       string
	Method     string
	Status     int
	Credential bool
}

// TestProviderFixture serves the lab's provider API when the CH-17 runtime test runs this binary in the provider's
// lab container; anywhere else it skips.
func TestProviderFixture(t *testing.T) {
	if os.Getenv("CODENAME_E2E_CH17_PROVIDER") != "1" {
		t.Skip("the provider fixture serves only in its lab container")
	}
	credential, err := os.ReadFile("/lab/token")
	if err != nil {
		t.Fatal("the provider fixture could not load its credential")
	}
	f := fixture{credential: credential, tunnels: make(map[string]map[string]string)}
	server := &http.Server{
		Addr: ":443", Handler: &f, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second,
	}
	if err := server.ListenAndServeTLS("/lab/tls.crt", "/lab/tls.key"); err != nil {
		t.Fatal("the provider fixture could not serve HTTPS")
	}
}

func (f *fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rawMode, err := os.ReadFile("/lab/mode")
	if err != nil {
		http.Error(w, "fixture mode unavailable", http.StatusServiceUnavailable)
		return
	}
	mode := strings.TrimSpace(string(rawMode))
	header, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	authorized := hasBearer && subtle.ConstantTimeCompare(f.credential, []byte(header)) == 1
	kind, status, response := f.reply(w, r, mode, authorized)
	line, err := json.Marshal(call{At: time.Now().UTC(), Kind: kind, Method: r.Method, Status: status, Credential: authorized})
	if err != nil || record(line) != nil {
		http.Error(w, "fixture observation unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch status {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "4")
	case http.StatusTemporaryRedirect:
		w.Header().Set("Location", "https://api.cloudflare.com"+probePath)
	}
	w.WriteHeader(status)
	if response != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": response})
	}
}

func record(line []byte) error {
	file, err := os.OpenFile("/lab/calls", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(file, string(line))
	if err := file.Close(); err != nil {
		return err
	}
	return writeErr
}

func (f *fixture) reply(w http.ResponseWriter, r *http.Request, mode string, authorized bool) (string, int, any) {
	if r.URL.Path == probePath {
		return "follow-up", http.StatusTeapot, nil
	}
	if r.Host == "api.cloudflare.com" && authorized && mode == "tunnel" && r.URL.Path == tunnelPath {
		return f.tunnelRequest(w, r)
	}
	if r.Host != "api.cloudflare.com" || r.Method != http.MethodGet {
		return "unapproved", http.StatusMethodNotAllowed, nil
	}
	if !authorized {
		return "credential", http.StatusForbidden, nil
	}
	switch r.URL.Path {
	case verifyPath:
		switch mode {
		case "denied":
			return "verify", http.StatusForbidden, nil
		case "rate-limit":
			return "verify", http.StatusTooManyRequests, nil
		case "unavailable":
			return "verify", http.StatusServiceUnavailable, nil
		case "redirect":
			return "verify", http.StatusTemporaryRedirect, nil
		}
		return "verify", http.StatusOK, map[string]string{"id": tokenID, "status": "active"}
	case policyPath:
		account := accountID
		if mode == "foreign-policy" {
			account = foreignID
		}
		permissions := []map[string]any{
			policy("com.cloudflare.api.account."+account, "Account API Tokens Read"),
			policy("com.cloudflare.api.account.zone."+zoneID, "DNS Write"),
		}
		if mode == "tunnel" {
			permissions = append(permissions, policy("com.cloudflare.api.account."+account, "Cloudflare Tunnel Write"))
		}
		return "policy", http.StatusOK, map[string]any{"id": tokenID, "status": "active", "policies": permissions}
	case zonePath:
		account := accountID
		if mode == "foreign-zone" {
			account = foreignID
		}
		return "zone", http.StatusOK, map[string]any{"id": zoneID, "name": "ch17.lab.example.test", "account": map[string]string{"id": account}}
	default:
		return "unapproved", http.StatusNotFound, nil
	}
}

func (f *fixture) tunnelRequest(w http.ResponseWriter, r *http.Request) (string, int, any) {
	switch r.Method {
	case http.MethodGet:
		tunnels := make([]map[string]string, 0, 1)
		name := r.URL.Query().Get("name")
		for id, tunnel := range f.tunnels {
			if name == "" || id == name {
				tunnels = append(tunnels, tunnel)
			}
		}
		return "tunnel-list", http.StatusOK, tunnels
	case http.MethodPost:
		var request struct {
			Name   string `json:"name"`
			Source string `json:"config_src"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&request) != nil ||
			!strings.HasPrefix(request.Name, "codename-") || request.Source != "cloudflare" || f.tunnels[request.Name] != nil {
			return "tunnel-create", http.StatusBadRequest, nil
		}
		digest := sha256.Sum256([]byte(request.Name))
		remote := work.ID(digest[:16])
		remote[6] = remote[6]&0x0f | 0x40
		remote[8] = remote[8]&0x3f | 0x80
		tunnel := map[string]string{"id": remote.String(), "account_tag": accountID, "name": request.Name, "config_src": request.Source}
		f.tunnels[request.Name] = tunnel
		return "tunnel-create", http.StatusOK, tunnel
	default:
		return "unapproved", http.StatusMethodNotAllowed, nil
	}
}

func policy(resource, permission string) map[string]any {
	return map[string]any{"effect": "allow", "resources": map[string]string{resource: "*"},
		"permission_groups": []map[string]string{{"name": permission}}}
}
