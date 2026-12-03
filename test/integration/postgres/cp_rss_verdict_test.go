//go:build integration && linux && cpperformance

package postgres_test

import "testing"

func TestQR11RSSVerdict(t *testing.T) {
	atLimit := [3]cpRSSPeak{
		{totalKiB: cpRSSLimitKiB, apiKiB: 40 * 1024, postgresKiB: cpPostgresRSSLimitKiB},
		{totalKiB: cpRSSLimitKiB, apiKiB: 56 * 1024, postgresKiB: cpPostgresRSSLimitKiB},
		{totalKiB: cpRSSLimitKiB, apiKiB: 40 * 1024, postgresKiB: cpPostgresRSSLimitKiB},
	}
	for _, tc := range []struct {
		name        string
		operational bool
		window      int
		increase    cpRSSPeak
		want        string
	}{
		{name: "exact limits", operational: true},
		{name: "partial within limits"},
		{name: "window A CP budget", operational: true, window: 0, increase: cpRSSPeak{totalKiB: 1}, want: "rss_budget_exceeded"},
		{name: "window B partial CP lower bound", window: 1, increase: cpRSSPeak{totalKiB: 1}, want: "rss_lower_bound_exceeded"},
		{name: "window C CP budget", operational: true, window: 2, increase: cpRSSPeak{totalKiB: 1}, want: "rss_budget_exceeded"},
		{name: "separate PostgreSQL budget", operational: true, window: 2, increase: cpRSSPeak{postgresKiB: 1}, want: "postgres_rss_budget_exceeded"},
		{name: "window B API regression", window: 1, increase: cpRSSPeak{apiKiB: 1}, want: "api_rss_regression"},
		{name: "window C API does not affect B regression", operational: true, window: 2, increase: cpRSSPeak{apiKiB: 32 * 1024}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			windows := atLimit
			window := &windows[tc.window]
			window.totalKiB += tc.increase.totalKiB
			window.apiKiB += tc.increase.apiKiB
			window.postgresKiB += tc.increase.postgresKiB
			reason, failures := cpRSSVerdict(tc.operational, windows)
			if reason != tc.want || (len(failures) > 0) != (tc.want != "") {
				t.Fatalf("reason=%q failures=%v, want %q", reason, failures, tc.want)
			}
		})
	}
}

func TestQR11WindowPeaksUseObservedTotals(t *testing.T) {
	var peak cpRSSPeak
	peak.add(cpRSSPeak{totalKiB: 190 * 1024, apiKiB: 40 * 1024, postgresKiB: 240 * 1024})
	peak.add(cpRSSPeak{totalKiB: 160 * 1024, apiKiB: 55 * 1024, postgresKiB: 250 * 1024})
	want := cpRSSPeak{totalKiB: 190 * 1024, apiKiB: 55 * 1024, postgresKiB: 250 * 1024}
	if peak != want {
		t.Fatalf("peak=%+v, want %+v", peak, want)
	}
}
