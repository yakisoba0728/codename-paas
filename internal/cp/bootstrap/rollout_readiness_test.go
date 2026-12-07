package bootstrap

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestSustainedReadinessUsesFreshReportsFromOneSession(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	candidate := readyCandidate{
		Operation: restartEvidenceID(1), Agent: restartEvidenceID(2), Resource: restartEvidenceID(3), Revision: restartEvidenceID(4),
		Prepared: 2, WorkDigest: work.Digest{5}, ImageDigest: work.Digest{6}, Generation: 2, RestartOrdinal: 10,
	}
	uplink := netip.MustParseAddrPort("10.0.0.10:8080")
	session, previous := restartEvidenceID(5), restartEvidenceID(6)
	sample := func(at time.Time, session work.ID, sequence uint64) postgres.ReadinessReport {
		ref := runtime.ResourceRef{ID: candidate.Resource, Generation: candidate.Generation}
		observation := agentwire.RuntimeObservation(ref, runtime.Observation{
			Ready: true, RevisionID: candidate.Revision, ObservedAt: at, Conditions: []work.ResourceCondition{work.ResourceReady},
			Docker: []runtime.DockerReplica{{Resource: ref, RevisionID: candidate.Revision, ImageDigest: candidate.ImageDigest,
				Uplink: uplink, RestartOrdinal: candidate.RestartOrdinal, Running: true}},
		}, runtime.AppliedResource{Generation: ref.Generation, RevisionID: candidate.Revision,
			WorkDigest: candidate.WorkDigest, OperationID: candidate.Operation, Step: candidate.Prepared, RestartOrdinal: candidate.RestartOrdinal})
		observation.Sequence = sequence
		observation.ReportProof = &agentwire.ReportProof{AgentId: candidate.Agent.String(), SessionId: session.String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: sequence}
		preimage, err := agentwire.SigningInput(observation)
		if err != nil {
			t.Fatal(err)
		}
		return postgres.ReadinessReport{SigningBytes: preimage, Signature: ed25519.Sign(private, preimage)}
	}
	reports := []postgres.ReadinessReport{sample(now, session, 3), sample(now.Add(-5*time.Second), session, 2), sample(now.Add(-10*time.Second), session, 1)}
	check := func(name string, reports []postgres.ReadinessReport, evaluation time.Time, ready bool) {
		t.Helper()
		got, ok := sustainedReadiness(reports, [32]byte(public), candidate, 10*time.Second, evaluation)
		if ok != ready || (ok && got != uplink) {
			t.Errorf("%s: ready=%t uplink=%v", name, ok, got)
		}
	}
	check("fresh", reports, now, true)
	check("stale", reports, now.Add(9*time.Second), false)
	reports[2] = sample(now.Add(-10*time.Second), previous, 1)
	check("a different session's clock", reports, now, false)
}

// A candidate that missed its readiness deadline failed its app health only
// when a report its node signed for that very candidate showed it unready.
// Missing or broken-off ready reports and another candidate's unready report
// leave the failure unclassified (E2E-06 ruling R-1·R-3).
func TestFailedCandidateHealthNeedsItsOwnUnreadyReport(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	candidate := readyCandidate{
		Operation: restartEvidenceID(1), Agent: restartEvidenceID(2), Resource: restartEvidenceID(3), Revision: restartEvidenceID(4),
		Prepared: 2, WorkDigest: work.Digest{5}, ImageDigest: work.Digest{6}, Generation: 2, RestartOrdinal: 10,
	}
	sample := func(at time.Time, ready bool, revision work.ID, ordinal uint64, sequence uint64) postgres.ReadinessReport {
		ref := runtime.ResourceRef{ID: candidate.Resource, Generation: candidate.Generation}
		seen := runtime.Observation{RevisionID: revision, ObservedAt: at,
			Docker: []runtime.DockerReplica{{Resource: ref, RevisionID: revision, ImageDigest: candidate.ImageDigest,
				Uplink: netip.MustParseAddrPort("10.0.0.10:8080"), RestartOrdinal: ordinal, Running: true}}}
		if ready {
			seen.Ready, seen.Conditions = true, []work.ResourceCondition{work.ResourceReady}
		}
		observation := agentwire.RuntimeObservation(ref, seen, runtime.AppliedResource{Generation: ref.Generation, RevisionID: revision,
			WorkDigest: candidate.WorkDigest, OperationID: candidate.Operation, Step: candidate.Prepared, RestartOrdinal: ordinal})
		observation.Sequence = sequence
		observation.ReportProof = &agentwire.ReportProof{AgentId: candidate.Agent.String(), SessionId: restartEvidenceID(5).String(),
			KeyId: "node-key", JournalCounter: 1, ReportSequence: sequence}
		preimage, err := agentwire.SigningInput(observation)
		if err != nil {
			t.Fatal(err)
		}
		return postgres.ReadinessReport{SigningBytes: preimage, Signature: ed25519.Sign(private, preimage)}
	}
	own, other := candidate.Revision, restartEvidenceID(9)
	for _, tc := range []struct {
		name    string
		reports []postgres.ReadinessReport
		want    bool
	}{
		{"unready report of the candidate", []postgres.ReadinessReport{sample(now, true, own, 10, 3), sample(now.Add(-5*time.Second), false, own, 10, 2)}, true},
		{"no report", nil, false},
		{"ready reports with a gap", []postgres.ReadinessReport{sample(now, true, own, 10, 2), sample(now.Add(-30*time.Second), true, own, 10, 1)}, false},
		{"another revision unready", []postgres.ReadinessReport{sample(now, false, other, 10, 1)}, false},
		{"another restart ordinal unready", []postgres.ReadinessReport{sample(now, false, own, 11, 1)}, false},
	} {
		if got := candidateUnhealthy(tc.reports, [32]byte(public), candidate); got != tc.want {
			t.Errorf("%s: unhealthy %t, want %t", tc.name, got, tc.want)
		}
	}
	forged := sample(now, false, own, 10, 1)
	forged.Signature[0] ^= 1
	if candidateUnhealthy([]postgres.ReadinessReport{forged}, [32]byte(public), candidate) {
		t.Error("an unready report the node did not sign classified the failure")
	}
}
