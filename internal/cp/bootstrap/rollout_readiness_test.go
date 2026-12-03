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
