package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func TestPreparedRenewalSignatureCannotAuthorizeWork(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	now := time.Now()
	cp := &workcodec.HelloResult{SessionId: sessionID, AgentId: reportID, TrustGeneration: 1, EnrollmentGeneration: 1, PolicyGeneration: 1}
	l := &live{cp: cp, writable: true, time: establish(now, now, now)}
	l.Verify = func(_ context.Context, _ string, body, signature []byte) error {
		if !ed25519.Verify(public, body, signature) {
			return ErrAuthority
		}
		return nil
	}
	lease := testLease(cp, &workcodec.Heartbeat{Sequence: 1})
	body, err := workcodec.RenewalLeasePrepareInput(lease)
	if err != nil {
		t.Fatal(err)
	}
	lease.Signature = ed25519.Sign(private, body)
	if prepared := l.verifyPreparedRenewal(t.Context(), lease, 1, now); prepared == nil || !prepared.deadline.After(now) {
		t.Fatal("candidate did not verify the preparation")
	}
	if err := l.verifyLease(t.Context(), lease, 1, now); err == nil || !l.leaseUntil.IsZero() {
		t.Fatal("prepared renewal authorized work")
	}
	body, err = workcodec.SigningInput(lease)
	if err != nil {
		t.Fatal(err)
	}
	lease.Signature = ed25519.Sign(private, body)
	if l.verifyPreparedRenewal(t.Context(), lease, 1, now) != nil {
		t.Fatal("ordinary work lease authenticated renewal preparation")
	}
	if err := l.verifyLease(t.Context(), lease, 1, now); err != nil || !l.leaseUntil.After(now) {
		t.Fatalf("ordinary lease did not authorize work: %v", err)
	}
}

func TestReplacementAcceptsFinalLeaseOnReconnect(t *testing.T) {
	s, p, j, _, _ := fakeSession()
	j.counter = 0
	s.RequireWorkLease = true
	ready := errors.New("ready after reconnect")
	s.Ready = func(context.Context) error { return ready }
	s.Verify = func(_ context.Context, _ string, body, _ []byte) error {
		if bytes.HasPrefix(body, []byte("codename.agent.v1/renewal-lease-prepare/1\x00")) {
			return ErrAuthority
		}
		return nil
	}
	cp, result, _ := startTest(t, s, p)
	p.recv <- cp
	receiveTest(t, p.out)
	h := receiveTest(t, p.out).(*workcodec.Heartbeat)
	p.recv <- testLease(cp, h)
	if err := receiveTest(t, result); !errors.Is(err, ready) {
		t.Fatalf("reconnected session did not use its ordinary lease: %v", err)
	}
}

func TestInitialSessionConfirmsPendingCertificateAfterRestart(t *testing.T) {
	s, p, j, _, _ := fakeSession()
	j.counter = 0
	s.Verify = verifyTestRenewalSignature
	ready := errors.New("ready after initial renewal")
	s.Ready = func(context.Context) error { return ready }
	cp, result, _ := startTest(t, s, p)
	p.recv <- cp
	receiveTest(t, p.out)
	first := receiveTest(t, p.out).(*workcodec.Heartbeat)
	confirmTestRenewal(t, p, cp, first)
	if err := receiveTest(t, result); !errors.Is(err, ready) {
		t.Fatalf("initial session did not complete renewal: %v", err)
	}
}
