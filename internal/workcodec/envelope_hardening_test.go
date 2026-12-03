package workcodec

import (
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
)

const envelopeFixtureID = "00000000-0000-4000-8000-000000000001"

func digestFixture() *SignedEnvelope {
	return &SignedEnvelope{
		InstallationId: envelopeFixtureID, OrgId: envelopeFixtureID, AgentId: envelopeFixtureID,
		TargetId: envelopeFixtureID, OperationId: envelopeFixtureID, ResourceId: envelopeFixtureID,
		SigningFormat: 1, Scope: agentv1.WorkScope_WORK_SCOPE_ORGANIZATION, TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER,
		Role: agentv1.AgentRole_AGENT_ROLE_WORKLOAD, Action: agentv1.Action_ACTION_ENSURE_VOLUME,
		Input: &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureVolume{EnsureVolume: &agentv1.EnsureVolume{}}},
	}
}

func bindFixtureDigests(t *testing.T, envelope *SignedEnvelope) {
	t.Helper()
	input, err := InputDigest(envelope.Input)
	if err != nil {
		t.Fatal(err)
	}
	envelope.InputDigest = input[:]
	key, err := WorkDigest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	envelope.WorkDigest = key[:]
}

func TestDigestsDoNotAuthorizeMissingEnvelopeBindings(t *testing.T) {
	const fixture = envelopeFixtureID
	for _, tc := range []struct {
		name   string
		change func(*SignedEnvelope)
		valid  bool
	}{
		{"organization", nil, true},
		{"missing installation", func(e *SignedEnvelope) { e.InstallationId = "" }, false},
		{"missing organization", func(e *SignedEnvelope) { e.OrgId = "" }, false},
		{"missing agent", func(e *SignedEnvelope) { e.AgentId = "" }, false},
		{"missing target", func(e *SignedEnvelope) { e.TargetId = "" }, false},
		{"missing operation", func(e *SignedEnvelope) { e.OperationId = "" }, false},
		{"missing resource", func(e *SignedEnvelope) { e.ResourceId = "" }, false},
		{"missing target kind", func(e *SignedEnvelope) { e.TargetKind = 0 }, false},
		{"missing role", func(e *SignedEnvelope) { e.Role = 0 }, false},
		{"unsupported signing format", func(e *SignedEnvelope) { e.SigningFormat++ }, false},
		{"organization with project", func(e *SignedEnvelope) { e.ProjectId = fixture }, false},
		{"organization with environment", func(e *SignedEnvelope) { e.EnvironmentId = fixture }, false},
		{"project", func(e *SignedEnvelope) { e.Scope, e.ProjectId = agentv1.WorkScope_WORK_SCOPE_PROJECT, fixture }, true},
		{"project with environment", func(e *SignedEnvelope) {
			e.Scope, e.ProjectId, e.EnvironmentId = agentv1.WorkScope_WORK_SCOPE_PROJECT, fixture, fixture
		}, false},
		{"environment", func(e *SignedEnvelope) {
			e.Scope, e.ProjectId, e.EnvironmentId = agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT, fixture, fixture
		}, true},
		{"environment without project", func(e *SignedEnvelope) {
			e.Scope, e.EnvironmentId = agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT, fixture
		}, false},
		{"environment without environment ID", func(e *SignedEnvelope) {
			e.Scope, e.ProjectId = agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT, fixture
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope := digestFixture()
			if tc.change != nil {
				tc.change(envelope)
			}
			bindFixtureDigests(t, envelope)
			if err := CheckEnvelopeDigests(envelope); (err == nil) != tc.valid {
				t.Fatalf("digest check = %v, expected valid = %t", err, tc.valid)
			}
		})
	}
}

func TestEnvelopeRejectsEachIndependentlyChangedDigest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(*SignedEnvelope)
	}{
		{"input digest", func(e *SignedEnvelope) { e.InputDigest[0] ^= 1 }},
		{"work digest", func(e *SignedEnvelope) { e.WorkDigest[0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := digestFixture()
			bindFixtureDigests(t, e)
			tc.tamper(e)
			if err := CheckEnvelopeDigests(e); err == nil {
				t.Fatal("changed digest accepted")
			}
		})
	}
}
