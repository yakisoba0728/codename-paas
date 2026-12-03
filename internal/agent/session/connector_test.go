package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func connectorSession(reconnect func(context.Context, *workcodec.SignedEnvelope) error) (*live, *workcodec.SignedEnvelope) {
	hello := &workcodec.Hello{InstallationId: "installation", OrgId: "org", AgentId: "agent", TargetId: "target",
		TrustGeneration: 3, EnrollmentGeneration: 4}
	controls := &workcodec.HelloResult{SessionId: "session", PolicyGeneration: 5, ProtocolVersion: 1}
	redelivery := &workcodec.SignedEnvelope{Step: 4, ResourceId: "tunnel", OperationId: "tunnel", ResourceGeneration: 2,
		InstallationId: hello.InstallationId, OrgId: hello.OrgId, AgentId: hello.AgentId, TargetId: hello.TargetId,
		TrustGeneration: hello.TrustGeneration, EnrollmentGeneration: hello.EnrollmentGeneration,
		PolicyGeneration: controls.PolicyGeneration, ProtocolVersion: controls.ProtocolVersion}
	return &live{Session: Session{ReconnectConnector: reconnect}, hello: hello, cp: controls}, redelivery
}

func connectorWindow(context.Context) (time.Time, error) { return time.Now().Add(time.Minute), nil }

func TestReconcileConnectorIgnoresForeignRedelivery(t *testing.T) {
	for name, change := range map[string]func(*workcodec.SignedEnvelope, *string){
		"another session":      func(_ *workcodec.SignedEnvelope, session *string) { *session = "earlier-session" },
		"operation step":       func(w *workcodec.SignedEnvelope, _ *string) { w.Step = 2 },
		"operation delivery":   func(w *workcodec.SignedEnvelope, _ *string) { w.OperationId = "operation" },
		"another installation": func(w *workcodec.SignedEnvelope, _ *string) { w.InstallationId = "other" },
		"another organization": func(w *workcodec.SignedEnvelope, _ *string) { w.OrgId = "other" },
		"another agent":        func(w *workcodec.SignedEnvelope, _ *string) { w.AgentId = "other" },
		"another target":       func(w *workcodec.SignedEnvelope, _ *string) { w.TargetId = "other" },
		"earlier trust":        func(w *workcodec.SignedEnvelope, _ *string) { w.TrustGeneration-- },
		"earlier enrollment":   func(w *workcodec.SignedEnvelope, _ *string) { w.EnrollmentGeneration-- },
		"earlier policy":       func(w *workcodec.SignedEnvelope, _ *string) { w.PolicyGeneration-- },
		"another protocol":     func(w *workcodec.SignedEnvelope, _ *string) { w.ProtocolVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			l, redelivery := connectorSession(func(context.Context, *workcodec.SignedEnvelope) error {
				t.Fatal("이 세션의 것이 아닌 재전달을 실행함")
				return nil
			})
			session := l.cp.SessionId
			change(redelivery, &session)
			if err := l.reconcileConnector(t.Context(), redelivery, session, connectorWindow); err != nil {
				t.Fatal(err)
			}
		})
	}
	l, redelivery := connectorSession(nil)
	if err := l.reconcileConnector(t.Context(), redelivery, l.cp.SessionId, connectorWindow); err != nil || l.reconciled != nil {
		t.Fatalf("커넥터가 없는 에이전트가 재전달을 처리함: %v", err)
	}
}

func TestReconcileConnectorRunsEachGenerationOnce(t *testing.T) {
	var runs int
	failure := errors.New("connector")
	var result error
	l, redelivery := connectorSession(func(ctx context.Context, w *workcodec.SignedEnvelope) error {
		if _, bounded := ctx.Deadline(); !bounded {
			t.Fatal("재전달 실행에 기한이 없음")
		}
		runs++
		return result
	})
	run := func(generation uint64, want int) {
		t.Helper()
		w := workcodec.Clone(redelivery)
		w.ResourceGeneration = generation
		if err := l.reconcileConnector(t.Context(), w, l.cp.SessionId, connectorWindow); err != nil || runs != want {
			t.Fatalf("세대 %d 재전달 뒤 실행 %d회(기대 %d회): %v", generation, runs, want, err)
		}
	}
	result = failure
	run(2, 1)
	result = nil
	run(2, 2)
	run(2, 2)
	run(1, 2)
	run(3, 3)
	run(2, 3)
	expired := errors.New("lease")
	w := workcodec.Clone(redelivery)
	w.ResourceGeneration = 4
	err := l.reconcileConnector(t.Context(), w, l.cp.SessionId, func(context.Context) (time.Time, error) { return time.Time{}, expired })
	if !errors.Is(err, expired) || runs != 3 {
		t.Fatalf("임대가 끝난 세션이 재전달을 실행함: %v", err)
	}
}
