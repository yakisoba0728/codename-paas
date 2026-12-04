package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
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
			m.Resources[0].Conditions = []agentv1.ResourceCondition{agentv1.ResourceCondition_RESOURCE_CONDITION_READY}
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
