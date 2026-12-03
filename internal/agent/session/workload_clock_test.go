package session

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestWorkloadObservationSignsSessionTimeAndPreservesAge(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		offset, age time.Duration
		safe, fresh bool
	}{
		{"node ahead", -45 * time.Second, 2 * time.Second, true, true},
		{"node behind", 45 * time.Second, 2 * time.Second, true, true},
		{"old sample", 45 * time.Second, 31 * time.Second, true, false},
		{"unsafe offset", 61 * time.Second, 2 * time.Second, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor := time.Now()
			s, pipe, _, _, _ := fakeSession()
			stream := pipe.Open(t.Context())
			t.Cleanup(func() { _ = stream.CloseRequest() })
			s.Sign = func(_ context.Context, payload []byte) ([]byte, error) { return ed25519.Sign(priv, payload), nil }
			hello := s.Identity
			hello.TargetKind, hello.Roles = workcodec.ServerTarget, append(hello.Roles, workcodec.WorkloadRole)
			l := live{Session: s, stream: stream, hello: hello, cp: &workcodec.HelloResult{SessionId: sessionID},
				time: establish(anchor.Add(tc.offset).Round(0), anchor, anchor)}

			at := time.Now().Add(-tc.age)
			if err := l.observe(t.Context(), readyWorkloadObservation(at)); err != nil {
				t.Fatal(err)
			}
			if reported := len(pipe.out) == 1; reported != tc.safe {
				t.Fatalf("session clock sent a readiness report=%t, want %t", reported, tc.safe)
			}
			if !tc.safe {
				return
			}
			report := receiveTest(t, pipe.out).(*workcodec.Observation)
			assertObservationWatermark(t, &l, report)
			if _, err := agentwire.VerifiedReportInput(report, pub); err != nil {
				t.Fatal(err)
			}
			want := at.Add(tc.offset)
			if got := report.GetObservedAt().AsTime(); got.Sub(want).Abs() > time.Millisecond {
				t.Fatalf("signed time = %v, want sample time %v", got, want)
			}
			_, err := agentwire.ParseWorkloadEvidence(report, time.Now().Add(tc.offset))
			if (err == nil) != tc.fresh {
				t.Fatalf("validation of %v old sample: %v", tc.age, err)
			}
		})
	}
}

func assertObservationWatermark(t *testing.T, session *live, report *workcodec.Observation) {
	t.Helper()
	marks := session.observationWatermarks()
	if len(marks) != 1 || marks[0].ResourceId != report.Resources[0].ResourceId || marks[0].Sequence != report.Sequence {
		t.Fatalf("signed observation was not reflected in the heartbeat: %v", marks)
	}
}

func TestObservationWatermarksKeepTheNewestResources(t *testing.T) {
	var session live
	for i := 0; i <= workcodec.ObservationWatermarkLimit; i++ {
		resource := work.ID{byte(i >> 8), byte(i), 1}
		session.recordObservation(resource.String(), uint64(i+1))
	}
	marks := session.observationWatermarks()
	if len(marks) != workcodec.ObservationWatermarkLimit || marks[0].Sequence != 2 ||
		marks[len(marks)-1].Sequence != workcodec.ObservationWatermarkLimit+1 {
		t.Fatalf("unexpected watermark range: %d entries", len(marks))
	}
}

func readyWorkloadObservation(at time.Time) *workcodec.Observation {
	ref := runtime.ResourceRef{ID: work.ID{1}, Generation: 2, Fence: 3}
	applied := runtime.AppliedResource{Generation: ref.Generation, RevisionID: work.ID{4},
		WorkDigest: work.Digest{5}, OperationID: work.ID{6}, Step: 1}
	return agentwire.RuntimeObservation(ref, runtime.Observation{
		Ready: true, RevisionID: applied.RevisionID, ObservedAt: at, Conditions: []work.ResourceCondition{work.ResourceReady},
		Docker: []runtime.DockerReplica{{Resource: ref, RevisionID: applied.RevisionID, ImageDigest: work.Digest{7}, Running: true}},
	}, applied)
}
