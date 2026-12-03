package workcodec

import (
	"fmt"
	"testing"
	"time"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func benchID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

func benchEnvelope(tb testing.TB) *agentv1.SignedEnvelope {
	tb.Helper()
	settings := &agentv1.WorkloadSettings{
		CpuRequestMillis: 250, MemoryRequestBytes: 256 << 20, CpuLimitMillis: 1000, MemoryLimitBytes: 512 << 20,
		Readiness: &agentv1.ProbeSpec{HttpPath: "/ready", Port: 8080, IntervalSeconds: 5, TimeoutSeconds: 2},
		Liveness:  &agentv1.ProbeSpec{HttpPath: "/live", Port: 8080, IntervalSeconds: 10, TimeoutSeconds: 2},
	}
	for i := range 16 {
		settings.Environment = append(settings.Environment, &agentv1.EnvironmentEntry{
			Key: fmt.Sprintf("SETTING_%02d", i), Value: fmt.Sprintf("value-%d", i),
		})
	}
	revision := &agentv1.EnsureRevision{
		ApplicationId: benchID(1), ServiceId: benchID(2), RevisionId: benchID(3), PlacementId: benchID(4), Slot: 1,
		Image: &agentv1.ImageReference{
			Repository: "registry.example.com/team/app", Digest: make([]byte, 32), CredentialVersionId: benchID(5),
		},
		Settings: settings,
		Ports:    []*agentv1.ServicePort{{Name: "http", Port: 8080, Protocol: "tcp"}},
		Volumes:  []*agentv1.VolumeMount{{ClaimId: benchID(6), MountPath: "/data"}},
	}
	for i := range 4 {
		revision.Secrets = append(revision.Secrets, &agentv1.SecretVersionRef{
			VersionId: benchID(10 + i), Purpose: "runtime-env", Key: fmt.Sprintf("SECRET_%d", i),
			Delivery: agentv1.SecretDeliveryMode_SECRET_DELIVERY_MODE_FILE,
		})
	}
	input := &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: revision}}
	issued := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	envelope := &agentv1.SignedEnvelope{
		InstallationId: benchID(20), OrgId: benchID(21), ProjectId: benchID(22), EnvironmentId: benchID(23),
		AgentId: benchID(24), TargetKind: agentv1.TargetKind_TARGET_KIND_SERVER, TargetId: benchID(25),
		Role: agentv1.AgentRole_AGENT_ROLE_WORKLOAD, Action: agentv1.Action_ACTION_ENSURE_REVISION,
		PolicyGeneration: 3, EnrollmentGeneration: 2, TrustGeneration: 1, OperationId: benchID(26), Step: 4,
		Sequence: 9, IssuedAt: timestamppb.New(issued), ExpiresAt: timestamppb.New(issued.Add(time.Minute)),
		KeyId: "work-key-1", Signature: make([]byte, 64), Nonce: make([]byte, 32), LeaseFence: 7, Input: input,
		SigningFormat: 1, ProtocolVersion: 1, ResourceGeneration: 5, Scope: agentv1.WorkScope_WORK_SCOPE_ENVIRONMENT,
		ResourceId: benchID(27), ResourceFence: 6, Attempt: 1,
	}
	inputDigest, err := InputDigest(input)
	if err != nil {
		tb.Fatal(err)
	}
	envelope.InputDigest = inputDigest[:]
	workDigest, err := WorkDigest(envelope)
	if err != nil {
		tb.Fatal(err)
	}
	envelope.WorkDigest = workDigest[:]
	if err := CheckEnvelopeDigests(envelope); err != nil {
		tb.Fatal(err)
	}
	return envelope
}

func benchReceipt() *agentv1.WorkReceipt {
	return &agentv1.WorkReceipt{
		OperationId: benchID(26), Step: 4, Sequence: 9, WorkDigest: make([]byte, 32),
		ReceiptPhase: agentv1.ReceiptPhase_RECEIPT_PHASE_COMPLETED, ObservedGeneration: 5,
		ResourceIds: []string{benchID(27)}, AgentId: benchID(24), TargetId: benchID(25),
		TrustGeneration: 1, EnrollmentGeneration: 2, LeaseFence: 7, ResourceGeneration: 5, ResourceFence: 6, Attempt: 1,
		ReportProof: &agentv1.ReportProof{
			SessionId: benchID(28), AgentId: benchID(24), KeyId: "node-key-1", JournalCounter: 11,
			ReportSequence: 11, Signature: make([]byte, 64), SessionChallenge: make([]byte, 32),
		},
	}
}

func BenchmarkCanonicalEnvelope(b *testing.B) {
	envelope := benchEnvelope(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Canonical(envelope); err != nil {
			b.Fatal(err)
		}
	}
}

// Canonical rejects the installation ID first, so the signature size must not decide what it allocates.
func BenchmarkCanonicalRejectsLargeMessage(b *testing.B) {
	message := &agentv1.SignedEnvelope{InstallationId: "invalid", Signature: make([]byte, 1<<20-32)}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Canonical(message); err == nil {
			b.Fatal("accepted a noncanonical installation ID")
		}
	}
}

func BenchmarkDecodeEnvelope(b *testing.B) {
	wire, err := Canonical(benchEnvelope(b))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := Decode(wire, new(agentv1.SignedEnvelope)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSigningInputEnvelope(b *testing.B) {
	envelope := benchEnvelope(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SigningInput(envelope); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCheckEnvelopeDigests(b *testing.B) {
	envelope := benchEnvelope(b)
	b.ReportAllocs()
	for b.Loop() {
		if err := CheckEnvelopeDigests(envelope); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeSignedWork(b *testing.B) {
	wire, err := Canonical(benchEnvelope(b))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeSignedWork(wire); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSigningInputReceipt(b *testing.B) {
	receipt := benchReceipt()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SigningInput(receipt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeWorkReceiptProof(b *testing.B) {
	wire, err := Canonical(benchReceipt())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeWorkReceiptProof(wire); err != nil {
			b.Fatal(err)
		}
	}
}
