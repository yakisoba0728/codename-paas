package secrets

import (
	"slices"
	"testing"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

func TestUnlockStoragePurposesKeepsValidPurposes(t *testing.T) {
	public, master := checkedKeyPair(t)
	defer master.Destroy()
	entry := func(purpose ports.SecretPurpose) WrappedStorageKey {
		recipient, wrapped, err := GenerateStorageKey(public, purpose)
		if err != nil {
			t.Fatal(err)
		}
		id, err := StorageKeyID(recipient)
		if err != nil {
			t.Fatal(err)
		}
		return WrappedStorageKey{Purpose: purpose, KeyID: id, Wrapped: wrapped, State: StorageKeyActive}
	}
	pull, runtime := entry("registry-pull"), entry("runtime")
	pasted := pull
	pasted.Purpose = "runtime"
	shared := sharedStorageKey(t, public, "build", "backup")
	for name, test := range map[string]struct {
		entries []WrappedStorageKey
		failed  []ports.SecretPurpose
	}{
		"valid":                {[]WrappedStorageKey{pull, runtime}, nil},
		"another purpose key":  {[]WrappedStorageKey{pull, pasted}, []ports.SecretPurpose{"runtime"}},
		"two active keys":      {[]WrappedStorageKey{pull, runtime, entry("runtime")}, []ports.SecretPurpose{"runtime"}},
		"unknown state":        {[]WrappedStorageKey{pull, {Purpose: "runtime", KeyID: runtime.KeyID, Wrapped: runtime.Wrapped, State: "revoked"}}, []ports.SecretPurpose{"runtime"}},
		"identity in two uses": {append([]WrappedStorageKey{pull}, shared...), []ports.SecretPurpose{"backup", "build"}},
	} {
		keys, failed, err := UnlockStoragePurposes(master, test.entries)
		if err != nil || !slices.Equal(failed, test.failed) {
			t.Fatalf("%s: failed purposes %v, %v", name, failed, err)
		}
		ids := keys.KeyIDs()
		for _, entry := range test.entries {
			if _, kept := ids[entry.Purpose]; kept == slices.Contains(test.failed, entry.Purpose) {
				t.Fatalf("%s: purpose %s kept = %v", name, entry.Purpose, kept)
			}
		}
		if ids["registry-pull"].Active != pull.KeyID {
			t.Fatalf("%s: the valid purpose lost its active key", name)
		}
		if _, err := UnlockStorageManifest(master, test.entries); (err == nil) != (len(test.failed) == 0) {
			t.Fatalf("%s: strict manifest decision %v", name, err)
		}
	}
}

func checkedKeyPair(t *testing.T) (string, secretvalue.Value) {
	t.Helper()
	public, master, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	return public, master
}

// sharedStorageKey wraps one identity for two purposes, which the master's
// public recipient alone allows.
func sharedStorageKey(t *testing.T, master string, purposes ...ports.SecretPurpose) []WrappedStorageKey {
	t.Helper()
	recipient, err := parseStorageRecipient(master)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	value := secretvalue.New([]byte(identity.String()))
	defer value.Destroy()
	var entries []WrappedStorageKey
	for _, purpose := range purposes {
		wrapped, err := wrapStorageKey(recipient, purpose, value)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, WrappedStorageKey{Purpose: purpose, KeyID: keyID(identity.Recipient()), Wrapped: wrapped, State: StorageKeyActive})
	}
	return entries
}
