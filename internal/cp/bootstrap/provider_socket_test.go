package bootstrap

import (
	"encoding/json"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func TestProviderRecipientsArePurposeLimited(t *testing.T) {
	master, identity, err := secrets.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Destroy()
	for _, test := range []struct {
		purpose string
		valid   bool
	}{
		{"connector", true},
		{"tailnet-join", true},
		{"provider-cloudflare", false},
		{"runtime", false},
	} {
		recipient, _, err := secrets.GenerateStorageKey(master, ports.SecretPurpose(test.purpose))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(map[string]string{test.purpose: recipient})
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := parseProviderRecipients(data); (err == nil && keys != nil) != test.valid {
			t.Errorf("purpose %s: %v", test.purpose, err)
		}
	}
}
