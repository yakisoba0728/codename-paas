//go:build integration && linux && cpperformance

package postgres_test

import (
	"testing"
	"time"
)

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

func TestQR11ForbiddenActivitiesInvalidateOnlyInsideWindows(t *testing.T) {
	start := time.Now()
	windows := []cpWindow{
		{start, start.Add(3 * time.Second)},
		{start.Add(7 * time.Second), start.Add(209 * time.Second)},
	}
	for _, activity := range []cpActivity{
		cpRequest, cpConnection, cpProfiler, cpForcedGC, cpMemoryReturn,
		cpTestHook, cpCadenceChange, cpGOGCChange, cpMemoryLimitChange, cpSlotOverrun,
	} {
		t.Run(string(activity), func(t *testing.T) {
			audit := &cpAudit{}
			audit.record(activity, start.Add(-time.Second))
			audit.record(activity, start.Add(4*time.Second))
			audit.record(activity, start.Add(210*time.Second))
			if violations := audit.violations(windows...); len(violations) != 0 {
				t.Fatalf("outside windows: %v", violations)
			}
			audit.record(activity, windows[0].begin)
			audit.record(activity, windows[1].end)
			if violations := audit.violations(windows...); len(violations) != 2 {
				t.Fatalf("want two violations at window boundaries, got %v", violations)
			}
		})
	}
}

func TestQR11PostgresRSSExcludesOtherProcessTrees(t *testing.T) {
	rows := map[int]cpProcRow{
		2: {name: "postgres", parent: 1, rssKiB: 100},
		3: {name: "postgres", parent: 2, rssKiB: 50},
		4: {name: "postgres", parent: 3, rssKiB: 25},
		5: {name: "unrelated", parent: 2, rssKiB: 800},
		6: {name: "postgres", parent: 1, rssKiB: 400},
	}
	if got := cpPostgresRSS(rows, 2); got != 175 {
		t.Fatalf("PostgreSQL fixture VmRSS = %d KiB, want 175", got)
	}
}

func TestQR11Schedule(t *testing.T) {
	ready := time.Unix(100, 0)
	response := time.Unix(140, 0)
	used := cpUsedSchedules(response)
	for _, tc := range []struct {
		schedule cpSchedule
		name     byte
		first    time.Time
	}{
		{cpColdSchedule(ready), 'A', ready.Add(2 * time.Second)},
		{used[0], 'B', response.Add(10 * time.Second)},
		{used[1], 'C', response.Add(200 * time.Second)},
	} {
		if tc.schedule.name != tc.name || tc.schedule.count != 5 {
			t.Fatalf("window %c schedule: %+v", tc.name, tc.schedule)
		}
		for i := range 5 {
			if got, want := tc.schedule.slot(i), tc.first.Add(time.Duration(i)*300*time.Millisecond); !got.Equal(want) {
				t.Fatalf("window %c slot %d = %v, want %v", tc.name, i, got, want)
			}
		}
	}
}

func TestQR11CountsTraceEventsAtWindowBoundaries(t *testing.T) {
	cold := cpWindow{time.Unix(100, 0), time.Unix(103, 0)}
	used := cpWindow{time.Unix(140, 0), time.Unix(342, 0)}
	trace := []byte("1970-01-01T00:01:40Z\tcheckpoint replication incomplete\n" +
		"1970-01-01T00:01:43Z\tJobScheduler: Ran successfully\n" +
		"1970-01-01T00:01:44Z\tJobScheduler: Ran successfully\n" +
		"1970-01-01T00:02:19Z\tgc 1 @0.040s\n" +
		"1970-01-01T00:02:20Z\tgc 2 @0.050s\n" +
		"1970-01-01T00:02:22Z\tJobCleaner: Ran successfully\n" +
		"1970-01-01T00:05:43Z\tgc 3 @0.080s\n")
	gc, periodic := cpTraceCounts(t, trace, cold, used)
	if gc != 1 || len(periodic[0]) != 2 || periodic[0]["checkpoint_replication_incomplete"] != 1 ||
		periodic[0]["river_job_schedule"] != 1 || len(periodic[1]) != 1 || periodic[1]["river_job_cleanup"] != 1 {
		t.Fatalf("GC = %d, periodic = %v", gc, periodic)
	}
}

func TestQR11AuditsHarnessControls(t *testing.T) {
	audit := &cpAudit{}
	begin := time.Now()
	for _, activity := range []cpActivity{cpProfiler, cpForcedGC, cpMemoryReturn, cpTestHook, cpCadenceChange} {
		before := len(audit.events)
		audit.runControl(activity, func() {
			if len(audit.events) != before+1 || audit.events[before].Activity != activity {
				t.Fatalf("no audit record before %q ran", activity)
			}
		})
	}
	if got := len(audit.violations(cpWindow{begin, time.Now()})); got != 5 {
		t.Fatalf("got %d forbidden controls, want 5", got)
	}
}

func TestQR11UsesLastResponseForBothSamplingAndGC(t *testing.T) {
	response := time.Now().Add(-time.Second)
	var window cpWindow
	var samples []cpSchedule
	var gcWindow cpWindow
	measureCPAfterResponse(&window, func() time.Time { return response }, func(schedule cpSchedule) {
		samples = append(samples, schedule)
	}, func(observed cpWindow) { gcWindow = observed })
	if len(samples) != 2 || !samples[0].anchor.Equal(response) || !samples[1].anchor.Equal(response) ||
		!gcWindow.begin.Equal(response) || !gcWindow.end.After(response) || gcWindow != window {
		t.Fatalf("last response %v: schedules %+v, GC window %+v, audit window %+v", response, samples, gcWindow, window)
	}
}
