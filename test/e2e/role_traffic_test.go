//go:build linux && deploy && integration

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/moby/moby/client"
)

const roleTrafficPeriod = 50 * time.Millisecond
const roleStableSamples = 20

func (r *roleEdge) servingBackends(ctx context.Context, route work.ID) ([]string, error) {
	management, err := netip.ParseAddrPort(r.management)
	if err != nil {
		return nil, err
	}
	revision, err := probe.LocalTraefikRevision(ctx, management, roleRouteHost)
	if err != nil {
		return nil, err
	}
	return probe.LocalTraefikBackends(ctx, management, roleRouteHost, "route-"+route.String(), revision)
}

type roleRequestSample struct {
	Scheduled         time.Time `json:",omitzero"`
	Started, Finished time.Time
	Status            int
	Variant, Instance string
	Error             string `json:",omitempty"`
}

func (r *roleEdge) sample(ctx context.Context) roleRequestSample {
	started := time.Now()
	variant, instance, status, err := r.request(ctx)
	s := roleRequestSample{Started: started, Finished: time.Now(), Status: status, Variant: variant, Instance: instance}
	if err != nil {
		s.Error = "connection"
		var transport interface{ Timeout() bool }
		if urlErr, ok := err.(*url.Error); ok {
			transport = urlErr
		}
		if transport != nil && transport.Timeout() {
			s.Error = "timeout"
		}
	}
	return s
}

func (r *roleEdge) collectTraffic(ctx context.Context, stop, ready chan struct{}, result chan<- []roleRequestSample) {
	var requests sync.WaitGroup
	var mu sync.Mutex
	var samples []roleRequestSample
	tick := time.NewTicker(roleTrafficPeriod)
	defer tick.Stop()
	for scheduled := 0; ; scheduled++ {
		select {
		case <-stop:
			requests.Wait()
			slices.SortFunc(samples, func(a, b roleRequestSample) int { return a.Started.Compare(b.Started) })
			result <- samples
			return
		case due := <-tick.C:
			requests.Go(func() {
				sample := r.sample(ctx)
				sample.Scheduled = due
				mu.Lock()
				samples = append(samples, sample)
				mu.Unlock()
			})
			if scheduled == roleStableSamples-1 {
				close(ready)
			}
		}
	}
}

func writeTrafficEvidence(t *testing.T, name string, value any) {
	t.Helper()
	if directory := os.Getenv("CN_E2E_ROLE_EVIDENCE_DIR"); directory != "" {
		file, err := os.Create(filepath.Join(directory, name))
		require(t, err)
		defer func() { require(t, file.Close()) }()
		require(t, json.NewEncoder(file).Encode(value))
	}
}

func TestE2E05(t *testing.T) {
	r, edge, nodes, key := prepareRoutedApp(t, 2)
	s := r.stack
	digest := r.installRoleImage(t, "replicated", key)
	op := r.releaseImage(t, digest)
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	route := r.checkRouteGeneration(t, op.Metadata.Uid)
	if len(r.runningOn(t, nodes[0])) != 1 || len(r.runningOn(t, nodes[1])) != 1 {
		t.Fatal("the two Docker nodes must each serve one instance before the outage")
	}
	before, err := edge.servingBackends(t.Context(), route)
	require(t, err)
	if len(before) != 2 {
		t.Fatal("the edge must initially serve both Docker nodes")
	}
	address, _ := s.nodeRouteNetwork(t, nodes[0].daemon)
	failed := 0
	for _, backend := range before {
		endpoint, err := url.Parse(backend)
		require(t, err)
		if endpoint.Hostname() == address.String() {
			failed++
		}
	}
	if failed != 1 {
		t.Fatal("the edge never served the approved endpoint of the node that will fail")
	}
	started := time.Now()
	_, err = s.engine.ContainerPause(t.Context(), nodes[0].daemon.Name, client.ContainerPauseOptions{})
	require(t, err)
	paused := true
	t.Cleanup(func() {
		if paused {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := s.engine.ContainerUnpause(ctx, nodes[0].daemon.Name, client.ContainerUnpauseOptions{})
			require(t, err)
		}
	})
	var excluded, stable time.Time
	var samples []roleRequestSample
	defer func() {
		writeTrafficEvidence(t, "e2e-05-traffic.json", map[string]any{
			"injected": started, "excluded": excluded, "stable": stable, "requests": samples,
		})
	}()
	streak := 0
	deadline := started.Add(30 * time.Second)
	for time.Now().Before(deadline) && (streak < roleStableSamples || excluded.IsZero()) {
		if excluded.IsZero() {
			if backends, err := edge.servingBackends(t.Context(), route); err == nil && len(backends) == 1 {
				backend, err := url.Parse(backends[0])
				require(t, err)
				if backend.Hostname() != address.String() {
					excluded = time.Now()
				}
			}
		}
		sample := edge.sample(t.Context())
		samples = append(samples, sample)
		if !excluded.IsZero() && sample.Status == http.StatusOK && sample.Variant == "replicated" && sample.Instance != "" {
			streak++
			if streak == 1 {
				stable = sample.Finished
			}
		} else {
			streak = 0
		}
		time.Sleep(roleTrafficPeriod)
	}
	if excluded.IsZero() || excluded.Sub(started) > 15*time.Second || streak < roleStableSamples || stable.Sub(started) > 30*time.Second {
		t.Fatalf("QR-07 health exclusion within 15s and stable serving within 30s not observed (excluded=%v stable=%v streak=%d)",
			excluded, stable, streak)
	}
	// The operator sees the excluded slot and the serving count, and Docker
	// does not refill the slot on the surviving node.
	r.waitSlotServing(t, map[work.ID]bool{nodes[0].server: false, nodes[1].server: true}, 1)
	if len(r.runningOn(t, nodes[1])) != 1 {
		t.Fatal("Docker refilled the excluded slot on the surviving node")
	}
	_, err = s.engine.ContainerUnpause(t.Context(), nodes[0].daemon.Name, client.ContainerUnpauseOptions{})
	require(t, err)
	paused = false
	s.wait("the original two healthy nodes to serve again", "public-edge", func() bool {
		backends, err := edge.servingBackends(s.ctx, route)
		return err == nil && len(backends) == len(before)
	})
	r.waitSlotServing(t, map[work.ID]bool{nodes[0].server: true, nodes[1].server: true}, 2)
	assertRoleCanaries(t, s)
}

// waitSlotServing waits until the assignment API shows the edge's signed view
// of each slot and the placement's serving count.
func (r *deployTenant) waitSlotServing(t *testing.T, want map[work.ID]bool, serving int) {
	t.Helper()
	message := fmt.Sprintf("edge serves %d of %d desired replicas", serving, len(want))
	deadline := time.Now().Add(30 * time.Second)
	var last []server.Assignment
	for time.Now().Before(deadline) {
		var page server.AssignmentPage
		decode(t, r.owner.get(t, "read the slot serving view", r.environment+"/assignments?pageSize=50"), http.StatusOK, "assignment list", &page)
		last = page.Items
		matched := 0
		for _, item := range page.Items {
			ready, listed := want[work.ID(item.Spec.ServerRef)]
			if !listed || item.Spec.PlacementRef.String() != r.placement || item.Status == nil ||
				len(item.Status.Conditions) != 1 {
				continue
			}
			condition := item.Status.Conditions[0]
			reason, phase := "EdgeServing", server.CommonPhaseReconciled
			if !ready {
				reason, phase = "EdgeExcluded", server.CommonPhaseDegraded
			}
			if condition.Type == "Ready" && condition.Reason == reason && condition.Message != nil && *condition.Message == message &&
				(item.Status.Phase == phase || (ready && item.Status.Phase == server.CommonPhasePending)) {
				matched++
			}
		}
		if matched == len(want) {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the assignment view never showed %d serving replicas of %d: %+v", serving, len(want), last)
}

type roleRollout struct {
	Variant, Digest, Instance string
	Revision                  work.ID
	Requested, Settled        time.Time
	Drained                   time.Time
}

func (r *deployTenant) rolloutResult(t *testing.T, op server.Operation, variant, digest string, started time.Time) roleRollout {
	t.Helper()
	s := r.stack
	s.waitProductOperation(t, op.Metadata.Uid, server.OperationPhaseSucceeded)
	var revision work.ID
	require(t, s.admin.QueryRow(s.ctx, `SELECT r.revision_id FROM codename.releases r
JOIN codename.revision_artifacts ra ON (ra.org_id,ra.revision_id)=(r.org_id,r.revision_id)
JOIN codename.artifact_submissions a ON (a.org_id,a.id)=(ra.org_id,ra.artifact_id)
WHERE r.org_id=$1 AND r.id=$2 AND a.digest=decode(substr($3,8),'hex')`, s.org, op.Metadata.Uid, digest).Scan(&revision))
	running := r.runningOn(t, r.node)
	if len(running) != 1 || running[0].Labels["codename.example/revision"] != revision.String() ||
		running[0].Labels["codename.example/digest"] != strings.TrimPrefix(digest, "sha256:") {
		t.Fatalf("the serving engine did not converge to revision %s at %s, found %d running workloads", revision, digest, len(running))
	}
	var readyEvidence bool
	require(t, s.admin.QueryRow(s.ctx, `SELECT EXISTS (SELECT FROM codename.rollout_workload_evidence
WHERE org_id=$1 AND operation_id=$2)`, s.org, op.Metadata.Uid).Scan(&readyEvidence))
	if !readyEvidence {
		t.Fatal("the product rollout reached success without workload readiness evidence")
	}
	engine, err := r.node.daemon.NewClient()
	require(t, err)
	defer func() { require(t, engine.Close()) }()
	live, err := engine.ContainerInspect(t.Context(), running[0].ID, client.ContainerInspectOptions{})
	require(t, err)
	return roleRollout{Variant: variant, Digest: digest, Revision: revision, Instance: live.Container.Config.Hostname,
		Requested: started, Settled: time.Now()}
}

func (r *deployTenant) drainTime(t *testing.T, op server.Operation, previous work.ID) time.Time {
	t.Helper()
	var input []byte
	var committed time.Time
	require(t, r.stack.admin.QueryRow(t.Context(), `SELECT i.canonical_input,w.committed_at FROM codename.step_signing_intents i
JOIN codename.work_receipts w USING (org_id,operation_id,step_no,sequence_no)
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.authorized_action='RetireRevision' AND w.phase='Completed' AND w.result_code IS NULL`,
		r.stack.org, op.Metadata.Uid).Scan(&input, &committed))
	decoded, err := agentwire.DecodeEnvelopeInput(input)
	require(t, err)
	retired := decoded.GetRetireRevision()
	if retired == nil || retired.RevisionId != previous.String() || retired.DrainTimeoutSeconds != 5 {
		t.Fatal("the retired revision or its signed drain time did not match the plan")
	}
	return committed
}

func TestE2E09(t *testing.T) {
	r, edge, _, key := prepareRoutedApp(t, 1)
	s := r.stack
	initial := r.installRoleImage(t, "baseline", key)
	started := time.Now()
	rollouts := []roleRollout{r.rolloutResult(t, r.releaseImage(t, initial), "baseline", initial, started)}
	bad := r.installRoleImage(t, "unready", key)
	variants := make(map[string]string, 10)
	for i := 1; i <= 10; i++ {
		name := fmt.Sprintf("rollout-%02d", i)
		variants[name] = r.installRoleImage(t, name, key)
	}

	requests := make(chan []roleRequestSample, 1)
	stop := make(chan struct{})
	seen := make(chan struct{})
	go edge.collectTraffic(t.Context(), stop, seen, requests)
	var samples []roleRequestSample
	var rollbackSeconds []float64
	defer func() {
		if samples == nil {
			close(stop)
			samples = <-requests
		}
		writeTrafficEvidence(t, "e2e-09-traffic.json", map[string]any{
			"requests": samples, "rollouts": rollouts, "rollbackSeconds": rollbackSeconds, "percentile": "nearest-rank",
		})
	}()
	<-seen
	for i := 1; i <= 10; i++ {
		name := fmt.Sprintf("rollout-%02d", i)
		previous := rollouts[len(rollouts)-1]
		started := time.Now()
		op := r.releaseImage(t, variants[name])
		current := r.rolloutResult(t, op, name, variants[name], started)
		current.Drained = r.drainTime(t, op, previous.Revision)
		rollouts = append(rollouts, current)
	}
	failed := r.releaseImage(t, bad)
	ended := s.waitProductOperation(t, failed.Metadata.Uid, server.OperationPhaseFailed)
	previous, stable := rollouts[len(rollouts)-2], rollouts[len(rollouts)-1]
	r.assertCandidateDiscarded(t, failed, stable.Revision)
	assertUserHealthFailure(t, ended)
	var returned roleRollout
	for i := 0; i < 10; i++ {
		if i > 0 {
			started := time.Now()
			op := s.planApply(t, r.appPath()+"/releases/plan", map[string]any{
				"baseGeneration": r.appGeneration(t), "revisionRef": stable.Revision.String(),
			})
			current := r.rolloutResult(t, op, stable.Variant, stable.Digest, started)
			current.Drained = r.drainTime(t, op, returned.Revision)
			rollouts = append(rollouts, current)
		}
		started := time.Now()
		rollback := s.planApply(t, r.appPath()+"/releases/rollback/plan", map[string]any{
			"baseGeneration": r.appGeneration(t), "placementRef": r.placement, "revisionRef": previous.Revision.String(),
		})
		accepted := time.Now()
		returned = r.rolloutResult(t, rollback, previous.Variant, previous.Digest, started)
		returned.Drained = r.drainTime(t, rollback, stable.Revision)
		rollouts = append(rollouts, returned)
		rollbackSeconds = append(rollbackSeconds, stableRoleResponse(t, edge, returned, accepted))
	}
	close(stop)
	samples = <-requests
	assertRoleRolloutTraffic(t, samples, rollouts)
	// For ten measurements the nearest-rank p95 is the largest observation.
	p95 := slices.Max(rollbackSeconds)
	if p95 > 60 {
		t.Fatalf("QR-05 rollback p95 %.3fs exceeded 60s", p95)
	}
	t.Logf("QR-04 20 RPS × 10회, 오류 0 · QR-05 롤백 p95 %.3f초 (표본 %d)", p95, len(rollbackSeconds))
	assertRoleCanaries(t, s)
}

// assertCandidateDiscarded checks that a failed rollout retired its own
// candidate before it ended, so only the serving instance still runs.
func (r *deployTenant) assertCandidateDiscarded(t *testing.T, failed server.Operation, serving work.ID) {
	t.Helper()
	running := r.runningOn(t, r.node)
	if len(running) != 1 || running[0].Labels["codename.example/revision"] != serving.String() {
		t.Fatalf("the failed rollout left %d running workloads, want only revision %s", len(running), serving)
	}
	var input []byte
	require(t, r.stack.admin.QueryRow(t.Context(), `SELECT i.canonical_input FROM codename.step_signing_intents i
JOIN codename.work_receipts w USING (org_id,operation_id,step_no,sequence_no)
WHERE i.org_id=$1 AND i.operation_id=$2 AND i.authorized_action='RetireRevision' AND w.phase='Completed' AND w.result_code IS NULL`,
		r.stack.org, failed.Metadata.Uid).Scan(&input))
	decoded, err := agentwire.DecodeEnvelopeInput(input)
	require(t, err)
	if retired := decoded.GetRetireRevision(); retired == nil || retired.RevisionId == serving.String() {
		t.Fatal("the failed rollout did not retire its own candidate")
	}
}

// assertUserHealthFailure checks that a candidate whose node reported it
// unready within the readiness window ended as user_health with no problem
// body, and kept that class through its own retirement (E2E-06 ruling R-1·R-3).
func assertUserHealthFailure(t *testing.T, ended server.Operation) {
	t.Helper()
	status := ended.Status
	if status == nil || status.FailureClass == nil || *status.FailureClass != "user_health" || status.Problem != nil {
		t.Fatalf("the failed candidate's operation = %s, want failureClass user_health and no problem", redacted(marshalDeploy(t, status)))
	}
}

func stableRoleResponse(t *testing.T, edge *roleEdge, returned roleRollout, accepted time.Time) float64 {
	t.Helper()
	streak := 0
	deadline := accepted.Add(time.Minute)
	var first time.Time
	for time.Now().Before(deadline) && streak < roleStableSamples {
		sample := edge.sample(t.Context())
		if sample.Status == http.StatusOK && sample.Variant == returned.Variant && sample.Instance == returned.Instance {
			streak++
			if streak == 1 {
				first = sample.Finished
			}
		} else {
			streak = 0
		}
		time.Sleep(roleTrafficPeriod)
	}
	if streak != roleStableSamples {
		t.Fatal("QR-05 prior digest did not serve 20 consecutive successful responses inside 60s")
	}
	return first.Sub(accepted).Seconds()
}

func assertRoleRolloutTraffic(t *testing.T, samples []roleRequestSample, rollouts []roleRollout) {
	t.Helper()
	if len(samples) < roleStableSamples {
		t.Fatal("QR-04 has fewer than 20 raw requests")
	}
	rps := float64(len(samples)-1) / samples[len(samples)-1].Started.Sub(samples[0].Started).Seconds()
	if rps < 19.8 {
		t.Fatalf("QR-04 raw requests did not sustain 20 RPS (observed %.3f)", rps)
	}
	window := 0
	for _, sample := range samples {
		for window+1 < len(rollouts) && !sample.Started.Before(rollouts[window+1].Requested) {
			window++
		}
		current := rollouts[window]
		valid := sample.Variant == current.Variant && sample.Instance == current.Instance
		if window > 0 && !sample.Finished.After(current.Drained) {
			previous := rollouts[window-1]
			valid = valid || sample.Variant == previous.Variant && sample.Instance == previous.Instance
		}
		if sample.Status != http.StatusOK || sample.Error != "" || !valid {
			t.Fatalf("QR-04 unexpected public response: %+v", sample)
		}
	}
}
