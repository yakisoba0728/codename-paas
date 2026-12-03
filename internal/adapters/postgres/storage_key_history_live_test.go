package postgres

import (
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestStorageKeyHistorySurvivesWorkerRestart(t *testing.T) {
	ctx, worker := openFixture(t, Worker)
	installation := scopeA.Ref().InstallationID
	old, next := strings.Repeat("1", 64), strings.Repeat("2", 64)
	manifest := map[ports.SecretPurpose]ports.SecretKeyIDs{"registry-pull": {Active: old}}
	requireOK(t, worker.RecordStorageKeyHistory(ctx, installation, manifest))
	manifest["registry-pull"] = ports.SecretKeyIDs{Active: next, Retired: []string{old}, Compromised: []string{old}}
	requireOK(t, worker.RecordStorageKeyHistory(ctx, installation, manifest))
	_, restarted := openFixture(t, Worker)
	requireOK(t, restarted.RecordStorageKeyHistory(ctx, installation, manifest))
	for _, rejected := range []ports.SecretKeyIDs{{Active: next}, {Active: next, Retired: []string{old}}, {Active: old, Retired: []string{next}}} {
		manifest["registry-pull"] = rejected
		if err := restarted.RecordStorageKeyHistory(ctx, installation, manifest); !errors.Is(err, errStorageKeyHistory) {
			t.Fatalf("restart accepted loss or reactivation of a retired key: %v", err)
		}
	}
}
