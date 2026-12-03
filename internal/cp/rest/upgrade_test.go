package rest

import "testing"

// R6DV-011: a held installation shows upgrade-in-progress while the root tool
// is live, and only a hold without it is an upgrade failure.
func TestAccessUpgradeNoticeAndLock(t *testing.T) {
	s := strictServer{}
	for _, tc := range []struct {
		state  AccessState
		reason string
		failed bool
	}{
		{AccessState{}, "", false},
		{AccessState{UpgradeInProgress: true}, "", false},
		{AccessState{UpgradeLocked: true, UpgradeInProgress: true}, "upgrade-in-progress", false},
		{AccessState{UpgradeLocked: true}, "upgrade-failed", true},
		{AccessState{UpgradeLocked: true, UpgradeInProgress: true, RestoreLocked: true}, "restore", false},
		{AccessState{UpgradeLocked: true, RestoreLocked: true, HistoryRegressed: true}, "cp-history-regressed", true},
	} {
		tc.state.AvailableVersion, tc.state.MinSafeVersion = "v1.2.0", "v1.1.0"
		got := s.accessStatus(tc.state)
		reason := ""
		if got.WriteLockReason != nil {
			reason = string(*got.WriteLockReason)
		}
		if reason != tc.reason || got.UpgradeFailureLocked == nil || *got.UpgradeFailureLocked != tc.failed ||
			got.AvailableVersion == nil || *got.AvailableVersion != "v1.2.0" || got.MinSafeVersion == nil || *got.MinSafeVersion != "v1.1.0" {
			t.Fatalf("access status for %+v: %+v", tc.state, got)
		}
	}
}
