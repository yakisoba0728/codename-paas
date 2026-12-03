package postgres

import (
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestStorageKeyHistorySurvivesWorkerRestart(t *testing.T) {
	ctx, worker := openFixture(t, Worker)
	installation := scopeA.Ref().InstallationID
	old, next, first, second := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	record := func(store *Store, keys map[ports.SecretPurpose]ports.SecretKeyIDs) []ports.SecretPurpose {
		t.Helper()
		rejected, err := store.RecordStorageKeyHistory(ctx, installation, keys)
		requireOK(t, err)
		return rejected
	}
	manifest := map[ports.SecretPurpose]ports.SecretKeyIDs{"registry-pull": {Active: old}, "runtime": {Active: first}}
	if rejected := record(worker, manifest); len(rejected) != 0 {
		t.Fatalf("first key IDs rejected for %v", rejected)
	}
	manifest = map[ports.SecretPurpose]ports.SecretKeyIDs{"registry-pull": {Active: next, Retired: []string{old}, Compromised: []string{old}}}
	if rejected := record(worker, manifest); len(rejected) != 0 {
		t.Fatalf("rotation rejected for %v", rejected)
	}
	_, restarted := openFixture(t, Worker)
	if rejected := record(restarted, manifest); len(rejected) != 0 {
		t.Fatalf("restart rejected the stored IDs for %v", rejected)
	}
	for _, lost := range []ports.SecretKeyIDs{{Active: next}, {Active: next, Retired: []string{old}}, {Active: old, Retired: []string{next}}} {
		manifest := map[ports.SecretPurpose]ports.SecretKeyIDs{"registry-pull": lost, "runtime": {Active: second, Retired: []string{first}}}
		if rejected := record(restarted, manifest); !slices.Equal(rejected, []ports.SecretPurpose{"registry-pull"}) {
			t.Fatalf("restart rejected %v instead of only the purpose that lost or reactivated a retired key", rejected)
		}
	}
	// The other purpose's rotation was appended despite the rejected purpose in the same manifest.
	if rejected := record(restarted, map[ports.SecretPurpose]ports.SecretKeyIDs{"runtime": {Active: first}}); !slices.Equal(rejected, []ports.SecretPurpose{"runtime"}) {
		t.Fatalf("history kept %v instead of the appended runtime rotation", rejected)
	}
}
