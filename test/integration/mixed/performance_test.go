//go:build integration

package mixed

import (
	"encoding/binary"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestSyntheticScale(t *testing.T) {
	for _, nodes := range []int{2, 20, 200} {
		t.Run(strconv.Itoa(nodes), func(t *testing.T) {
			goruntime.GC()
			before := processRSS(t)
			var timings []time.Duration
			for sample := byte(1); sample <= 10; sample++ {
				timings = append(timings, runSynthetic(t, nodes, sample)...)
			}
			logScaleSample(t, "synthetic", nodes, before, processRSS(t), timings)
		})
	}
}

func runSynthetic(t *testing.T, nodes int, sample byte) []time.Duration {
	t.Helper()
	deployments := make([]releases.Deployment, 0, nodes)
	revision := releases.Revision{ID: work.ID{20, sample}, Digest: work.Digest{31, sample}}
	for index := 1; index <= nodes; index++ {
		id := work.ID{1}
		binary.BigEndian.PutUint32(id[12:], uint32(index))
		resource, agent, host, placement := id, id, id, id
		resource[0], agent[0], host[0], placement[0] = 2, 3, 4, 5
		kind := work.RuntimeDocker
		if index%2 == 0 {
			kind = work.RuntimeKubernetes
			host = work.ID{}
		}
		target := releases.Target{Ref: work.TargetRef{Kind: kind, TargetID: id, AgentID: agent},
			ResourceID: resource, HostID: host}
		deployments = append(deployments, releases.Deployment{PlacementID: placement, Revision: revision,
			Targets: []releases.Target{target}})
	}
	op := work.ID{sample}
	var state releases.State
	require(t, state.Start(releases.Plan{OperationID: op, Generation: 1, Fence: 1, Deployments: deployments}))
	timings := make([]time.Duration, 0, nodes*4)
	for {
		started := time.Now()
		step, available, err := state.Next(op)
		require(t, err)
		if !available {
			break
		}
		require(t, state.Record(releases.Result{Token: step.Token, Effect: releases.Succeeded, ObservedAt: time.Now()}))
		timings = append(timings, time.Since(started))
	}
	if state.Run.Status != releases.Successful || len(timings) < nodes*3 {
		t.Fatalf("synthetic rollout %d targets: status=%v phases=%d", nodes, state.Run.Status, len(timings))
	}
	return timings
}

func logScaleSample(t *testing.T, mode string, nodes int, before, after string, values []time.Duration) {
	t.Helper()
	if len(values) == 0 {
		t.Fatal("rollout phase samples not observed")
	}
	load, err := os.ReadFile("/proc/loadavg")
	require(t, err)
	uptime, err := os.ReadFile("/proc/uptime")
	require(t, err)
	slices.Sort(values)
	t.Logf("PERF_SCALE mode=%s nodes=%d samples=%d p95=%s rss_before=%s rss_after=%s utc=%s uptime=%q load=%q",
		mode, nodes, len(values), values[(len(values)*95+99)/100-1], before, after,
		time.Now().UTC().Format(time.RFC3339), strings.TrimSpace(string(uptime)), strings.TrimSpace(string(load)))
}

func processRSS(t *testing.T) string {
	t.Helper()
	stats, err := os.ReadFile("/proc/self/status")
	require(t, err)
	for _, line := range strings.Split(string(stats), "\n") {
		if rss, found := strings.CutPrefix(line, "VmRSS:"); found {
			return strings.TrimSpace(rss)
		}
	}
	t.Fatal("process RSS unavailable")
	return ""
}
