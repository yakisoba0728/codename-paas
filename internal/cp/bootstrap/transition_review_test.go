package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

func TestTransitionReviewRequiresCurrentServingProof(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(public)
	resource, target, revision := work.ID{1}, work.ID{2}, work.ID{3}
	agent, session := work.ID{4}, work.ID{5}
	_, raw, err := agentwire.PrepareKubernetesRevision(runtime.KubernetesRevisionSpec{
		Ref: work.ResourceRef{ID: resource}, Stage: runtime.KubernetesShift, RevisionID: revision,
		ExpectedActiveRevisionID: work.ID{6}, Repository: "docker.io/library/nginx", Digest: work.Digest{1}, Port: 80, Replicas: 1,
	}, "app")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	proof := postgres.TransitionReview{
		Role: connectorRole, Floor: 7, LeaseUntil: now.Add(time.Minute), PreviousInput: raw,
		Evidence: ports.TransitionAdoptionEvidence{TransitionAdoptionRequest: ports.TransitionAdoptionRequest{
			Target: target, Resource: resource,
		}, Agent: agent, Session: session, Generation: 1},
		Node: postgres.AgentIdentityRow{Target: target, RoleNames: []string{connectorRole},
			PublicKey: [32]byte(public), KeyFingerprint: fingerprint, ExpiresAt: now.Add(time.Minute)},
	}
	report := func() *agentwire.Observation {
		challenge := work.SessionChallenge(session)
		out := agentwire.RuntimeObservation(runtime.ResourceRef{ID: resource, Generation: 1},
			runtime.Observation{RevisionID: revision, Ready: true, ObservedAt: now,
				Conditions: []work.ResourceCondition{work.ResourceServing}}, runtime.AppliedResource{})
		out.Sequence = 7
		out.ReportProof = &agentwire.ReportProof{AgentId: agent.String(), SessionId: session.String(),
			KeyId: hex.EncodeToString(fingerprint[:]), SessionChallenge: challenge[:], ReportSequence: 7}
		return out
	}
	for _, scenario := range []struct {
		name   string
		change func(*postgres.TransitionReview, *agentwire.Observation)
	}{
		{name: "empty journal with serving proof"},
		{name: "ready deployment only", change: func(_ *postgres.TransitionReview, m *agentwire.Observation) {
			ready := agentwire.RuntimeObservation(runtime.ResourceRef{ID: resource, Generation: 1},
				runtime.Observation{Conditions: []work.ResourceCondition{work.ResourceReady}}, runtime.AppliedResource{})
			m.Resources[0].Conditions = ready.Resources[0].Conditions
		}},
		{name: "unapproved revision", change: func(_ *postgres.TransitionReview, m *agentwire.Observation) {
			m.Resources[0].RevisionId = (work.ID{8}).String()
		}},
		{name: "advanced watermarks", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.Floor++ }},
		{name: "different session", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.Evidence.Session = work.ID{9} }},
		{name: "expired lease", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.LeaseUntil = now.Add(-time.Second) }},
		{name: "unknown node key", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.Node.PublicKey = [32]byte{1} }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			input, observation := proof, report()
			if scenario.change != nil {
				scenario.change(&input, observation)
			}
			preimage, err := agentwire.SigningInput(observation)
			if err != nil {
				t.Fatal(err)
			}
			input.Reports = []postgres.SignedObservation{{SigningBytes: preimage, Signature: ed25519.Sign(private, preimage)}}
			got, err := verifyTransitionReview(input)
			if scenario.change == nil {
				if err != nil || got.Revision != revision || got.Sequence != 7 || got.Report == (work.Digest{}) {
					t.Fatalf("serving proof was not retained: %+v, %v", got, err)
				}
			} else if err == nil {
				t.Fatalf("invalid proof selected revision %v", got.Revision)
			}
		})
	}
}

func TestRouteTransitionRejectsMissingOrUnboundWorkloadEvidence(t *testing.T) {
	ref := work.ResourceRef{ID: work.ID{18}, Generation: 2, Fence: 3}
	approved := work.RouteIntent{Resource: ref, Group: work.ID{19}, Hostname: "app.example.test",
		Backends: []work.ApprovedEndpoint{{Host: "10.2.0.1", Port: 33000,
			Binding: work.RouteBackendBinding{ID: work.ID{20}, Revision: work.ID{21}, Placement: work.ID{22}, Target: work.ID{23}},
		}}}
	digest, err := agentwire.RouteTransitionDigestForIntent(approved)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	proof := routeWorkloadFixture(t, approved.Backends[0], now)
	report := &runtime.RouteTransitionReport{Group: approved.Group, Hostname: string(approved.Hostname), Digest: digest}
	for _, scenario := range []struct {
		name   string
		change func(*postgres.RouteBackendReview, *runtime.RouteTransitionReport)
	}{
		{name: "matching current workload proof"},
		{name: "missing backend evidence", change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Reports = nil }},
		{name: "newer workload watermark", change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Floor++ }},
		{name: "different workload target", change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Node.Target = work.ID{99} }},
		{name: "different route configuration", change: func(_ *postgres.RouteBackendReview, r *runtime.RouteTransitionReport) { r.Digest[0]++ }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p, current := proof, *report
			if scenario.change != nil {
				scenario.change(&p, &current)
			}
			result, err := validateEdgeTransition(postgres.TransitionReview{
				CheckBackend: func(work.ApprovedEndpoint) (postgres.RouteBackendReview, error) { return p, nil },
			}, approved, &current, now)
			if (scenario.change == nil) != (err == nil && result == digest) {
				t.Fatalf("route verification = %v, error %v", result, err)
			}
		})
	}
}

func routeWorkloadFixture(t *testing.T, endpoint work.ApprovedEndpoint, now time.Time) postgres.RouteBackendReview {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := postgres.RouteBackendReview{Agent: work.ID{24}, Session: work.ID{25}, Operation: work.ID{26}, Service: work.ID{27},
		Step: 0, Floor: 4, Journal: 3, Generation: 2, Work: work.Digest{1},
		Node: postgres.AgentIdentityRow{Target: endpoint.Binding.Target, PublicKey: [32]byte(public),
			KeyFingerprint: sha256.Sum256(public), ExpiresAt: now.Add(time.Minute)}}
	resource := runtime.ResourceRef{ID: proof.Service, Generation: 2}
	applied := runtime.AppliedResource{Generation: resource.Generation, RevisionID: endpoint.Binding.Revision,
		WorkDigest: proof.Work, OperationID: proof.Operation}
	observation := agentwire.RuntimeObservation(resource, runtime.Observation{
		Ready: true, RevisionID: endpoint.Binding.Revision, ObservedAt: now, Conditions: []work.ResourceCondition{work.ResourceReady},
		Docker: []runtime.DockerReplica{{Resource: resource, RevisionID: endpoint.Binding.Revision, Running: true,
			Uplink: netip.AddrPortFrom(netip.MustParseAddr(endpoint.Host), endpoint.Port), ImageDigest: work.Digest{2}}},
	}, applied)
	observation.Sequence = proof.Floor
	challenge := work.SessionChallenge(proof.Session)
	observation.ReportProof = &agentwire.ReportProof{AgentId: proof.Agent.String(), SessionId: proof.Session.String(),
		KeyId: hex.EncodeToString(proof.Node.KeyFingerprint[:]), SessionChallenge: challenge[:],
		ReportSequence: proof.Floor, JournalCounter: proof.Journal}
	body, err := agentwire.SigningInput(observation)
	if err != nil {
		t.Fatal(err)
	}
	proof.Reports = []postgres.ReadinessReport{{SigningBytes: body, Signature: ed25519.Sign(private, body)}}
	return proof
}
