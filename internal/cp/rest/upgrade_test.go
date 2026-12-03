package rest

import "testing"

func TestAccessUpgradeNoticeAndLock(t *testing.T) {
	s := strictServer{}
	state := AccessState{UpgradeFailureLocked: true, AvailableVersion: "v1.2.0", MinSafeVersion: "v1.1.0"}
	for _, want := range []string{"upgrade-failed", "restore", "cp-history-regressed"} {
		got := s.accessStatus(state)
		if got.UpgradeFailureLocked == nil || !*got.UpgradeFailureLocked || got.WriteLockReason == nil ||
			string(*got.WriteLockReason) != want || got.AvailableVersion == nil || *got.AvailableVersion != state.AvailableVersion ||
			got.MinSafeVersion == nil || *got.MinSafeVersion != state.MinSafeVersion {
			t.Fatalf("incorrect access status: %+v", got)
		}
		if state.RestoreLocked {
			state.HistoryRegressed = true
		}
		state.RestoreLocked = true
	}
}
