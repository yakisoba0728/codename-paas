package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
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
		name    string
		change  func(*postgres.TransitionReview, *agentwire.Observation)
		pending bool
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
		{name: "advanced watermarks", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.Floor++ }, pending: true},
		{name: "advanced journal", change: func(p *postgres.TransitionReview, _ *agentwire.Observation) { p.Evidence.Journal++ }, pending: true},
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
			} else if !errors.Is(err, errcode.RUN002) {
				t.Fatalf("invalid proof was not E-RUN-002: %v", err)
			} else if errors.Is(err, ports.ErrTransitionObservationPending) != scenario.pending {
				t.Fatalf("observation pending = %t, want %t: %v", !scenario.pending, scenario.pending, err)
			}
		})
	}
}

// A floor with no stored report waits for the worker; two stored reports
// with one sequence are a conflict and do not.
func TestTransitionReviewPendingOnlyWithoutStoredReport(t *testing.T) {
	now := time.Now().UTC()
	input := postgres.TransitionReview{Role: connectorRole, Floor: 7, LeaseUntil: now.Add(time.Minute)}
	if _, _, _, pending := latestTransitionReport(input, now); !pending {
		t.Fatal("a floor without a stored report did not wait for the worker")
	}
	input.Reports = []postgres.SignedObservation{{SigningBytes: []byte{1}, Signature: make([]byte, ed25519.SignatureSize)}}
	if _, _, _, pending := latestTransitionReport(input, now); pending {
		t.Fatal("an unverifiable stored report waited for the worker")
	}
}

func TestRouteTransitionRejectsMissingOrUnboundWorkloadEvidence(t *testing.T) {
	const backendPort = 80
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
	report := &runtime.RouteTransitionReport{Group: approved.Group, Hostname: string(approved.Hostname), Digest: digest}
	for _, scenario := range []struct {
		name     string
		port     uint32
		accepted bool
		change   func(*postgres.RouteBackendReview, *runtime.RouteTransitionReport)
	}{
		{name: "matching current workload proof", port: backendPort, accepted: true},
		{name: "tampered workload signature", port: backendPort, change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) {
			p.Reports = []postgres.SignedObservation{{SigningBytes: p.Reports[0].SigningBytes, Signature: make([]byte, 64)}}
		}},
		{name: "missing backend evidence", port: backendPort, change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Reports = nil }},
		{name: "newer workload watermark", port: backendPort, change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Floor++ }},
		{name: "different workload target", port: backendPort, change: func(p *postgres.RouteBackendReview, _ *runtime.RouteTransitionReport) { p.Node.Target = work.ID{99} }},
		{name: "zero backend port", port: 0},
		{name: "backend port above uint16", port: 65536},
		{name: "different route configuration", port: backendPort, change: func(_ *postgres.RouteBackendReview, r *runtime.RouteTransitionReport) { r.Digest[0]++ }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p, current := routeWorkloadFixture(t, approved.Backends[0], now, scenario.port), *report
			if scenario.change != nil {
				scenario.change(&p, &current)
			}
			result, err := validateEdgeTransition(postgres.TransitionReview{
				CheckBackend: func(work.ApprovedEndpoint) (postgres.RouteBackendReview, error) { return p, nil },
			}, approved, &current, now)
			if scenario.accepted {
				if err != nil || result.Digest != digest {
					t.Fatalf("route verification = %v, error %v", result, err)
				}
				return
			}
			if !errors.Is(err, errcode.RUN002) {
				t.Fatalf("route verification = %v, error %v, want %v", result, err, errcode.RUN002)
			}
		})
	}
}

func routeWorkloadFixture(t *testing.T, endpoint work.ApprovedEndpoint, now time.Time, port uint32) postgres.RouteBackendReview {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	proof := postgres.RouteBackendReview{Agent: work.ID{24}, Session: work.ID{25}, Service: work.ID{27}, Slot: 1,
		Floor: 4, Journal: 3, LeaseUntil: now.Add(time.Minute),
		Placed: postgres.PlacedRevision{ID: endpoint.Binding.Revision, Repository: "docker.io/library/nginx", ImageDigest: work.Digest{2}, Port: port},
		Node: postgres.AgentIdentityRow{Target: endpoint.Binding.Target, PublicKey: [32]byte(public),
			KeyFingerprint: sha256.Sum256(public), ExpiresAt: now.Add(time.Minute)}}
	_, input, err := agentwire.PrepareDockerRevision(agentwire.DockerRevisionInput{
		Application: work.ID{30}, Service: proof.Service, Revision: endpoint.Binding.Revision, Placement: endpoint.Binding.Placement,
		Slot: proof.Slot, Repository: proof.Placed.Repository, ImageDigest: proof.Placed.ImageDigest, Port: proof.Placed.Port,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof.ReadWork = func(generation uint64) ([]postgres.RouteBackendWork, error) {
		if generation != 2 {
			return nil, nil
		}
		return []postgres.RouteBackendWork{{Operation: work.ID{26}, Digest: work.Digest{1}, Input: input}}, nil
	}
	resource := runtime.ResourceRef{ID: proof.Service, Generation: 3}
	serving := runtime.DockerReplica{Resource: runtime.ResourceRef{ID: proof.Service, Generation: 2},
		InstanceID: strings.Repeat("a", 64), PlacementID: endpoint.Binding.Placement, Slot: 1,
		RevisionID: endpoint.Binding.Revision, Running: true, ImageDigest: proof.Placed.ImageDigest,
		Uplink: netip.AddrPortFrom(netip.MustParseAddr(endpoint.Host), endpoint.Port),
		// The runtime digest accepts a uint16; reflect the value that narrowing this port would yield.
		SpecDigest: runtime.DockerSpecDigest(proof.Placed.Repository, proof.Placed.ImageDigest, uint16(port), 0, 0, nil)}
	candidate := serving
	candidate.Resource, candidate.InstanceID, candidate.RevisionID = resource, strings.Repeat("b", 64), work.ID{29}
	candidate.Uplink = netip.AddrPortFrom(serving.Uplink.Addr(), serving.Uplink.Port()+1)
	observation := agentwire.RuntimeObservation(resource, runtime.Observation{
		Ready: true, RevisionID: candidate.RevisionID, ObservedAt: now, Conditions: []work.ResourceCondition{work.ResourceReady},
		Docker: []runtime.DockerReplica{candidate, serving},
	}, runtime.AppliedResource{Generation: resource.Generation, RevisionID: candidate.RevisionID,
		WorkDigest: work.Digest{3}, OperationID: work.ID{31}})
	observation.Sequence = proof.Floor
	challenge := work.SessionChallenge(proof.Session)
	observation.ReportProof = &agentwire.ReportProof{AgentId: proof.Agent.String(), SessionId: proof.Session.String(),
		KeyId: hex.EncodeToString(proof.Node.KeyFingerprint[:]), SessionChallenge: challenge[:],
		ReportSequence: proof.Floor, JournalCounter: proof.Journal}
	body, err := agentwire.SigningInput(observation)
	if err != nil {
		t.Fatal(err)
	}
	proof.Reports = []postgres.SignedObservation{{SigningBytes: body, Signature: ed25519.Sign(private, body)}}
	return proof
}
