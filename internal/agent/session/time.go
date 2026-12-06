package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type timeAnchor struct {
	local, server time.Time
	uncertainty   time.Duration
	safe          bool
}

func establish(server, sent, received time.Time) timeAnchor {
	rtt := received.Sub(sent)
	midpoint := sent.Add(rtt / 2)
	delta := server.Sub(midpoint)
	uncertainty := rtt/2 + time.Second
	return timeAnchor{midpoint, server, uncertainty, delta.Abs() <= time.Minute && uncertainty <= 5*time.Second}
}

func (t timeAnchor) estimate(now time.Time) (time.Time, bool) {
	elapsed := now.Sub(t.local)
	wallElapsed := now.Round(0).Sub(t.local.Round(0))
	uncertainty := t.uncertainty + elapsed/10000
	return t.server.Add(elapsed).Add(uncertainty), t.safe && uncertainty <= 5*time.Second &&
		(wallElapsed-elapsed).Abs() < time.Second
}

// observationTime maps the time of the sample to the signed session clock.
func (t timeAnchor) observationTime(observed, now time.Time) (time.Time, bool) {
	if _, safe := t.estimate(now); !safe || observed.After(now) {
		return time.Time{}, false
	}
	return t.server.Add(now.Sub(t.local)).Add(observed.Sub(now)), true
}

func (t timeAnchor) validWork(w *workcodec.SignedEnvelope, received, now time.Time) error {
	if w.IssuedAt.CheckValid() != nil || w.ExpiresAt.CheckValid() != nil {
		return authorityFailure("work-time")
	}
	return t.validWindow(w.IssuedAt.AsTime(), w.ExpiresAt.AsTime(), received, now, time.Minute)
}

func (t timeAnchor) validWindow(issued, expires, received, now time.Time, limit time.Duration) error {
	latest, safe := t.estimate(now)
	ttl := expires.Sub(issued)
	if !safe || ttl <= 0 || ttl > limit || issued.After(latest) ||
		!latest.Before(expires) || !now.Before(received.Add(ttl)) {
		return authorityFailure("time-window")
	}
	return nil
}

func (l *live) verify(ctx context.Context, m workcodec.Message, keyID string, signature []byte) error {
	if keyID == "" || len(signature) != 64 {
		return authorityFailure("signature-shape")
	}
	body, err := workcodec.SigningInput(m)
	if err != nil {
		return err
	}
	return l.Verify(ctx, keyID, body, signature)
}

func (l *live) verifyCheckpoint(ctx context.Context, cp *workcodec.HelloResult, sent, received time.Time) error {
	h, proof := l.hello, cp.CheckpointProof
	if proof == nil || !bytes.Equal(proof.ClientNonce, h.ClientNonce) || len(cp.SessionChallenge) != 32 ||
		len(cp.ExpectedJournalDigest) != 32 || cp.SessionId == "" ||
		cp.AgentId != h.AgentId || cp.EnrollmentGeneration != h.EnrollmentGeneration ||
		cp.TrustGeneration != h.TrustGeneration || !l.confirmCapabilities(cp) || !withinRange(h, cp) ||
		cp.ServerTime.CheckValid() != nil || proof.ExpiresAt.CheckValid() != nil {
		return authorityFailure("checkpoint-scope")
	}
	if err := l.verify(ctx, cp, proof.KeyId, proof.Signature); err != nil {
		return err
	}
	l.time = establish(cp.ServerTime.AsTime(), sent, received)
	ttl := proof.ExpiresAt.AsTime().Sub(cp.ServerTime.AsTime())
	if ttl <= received.Sub(sent)+time.Second || ttl > 30*time.Second {
		return authorityFailure("checkpoint-ttl")
	}
	return nil
}

func withinRange(h *workcodec.Hello, cp *workcodec.HelloResult) bool {
	if cp.ProtocolVersion == 0 {
		return cp.ObservationMode != workcodec.Normal
	}
	return cp.ProtocolVersion >= h.MinProtocolVersion && cp.ProtocolVersion <= h.ProtocolVersion
}

type preparedRenewal struct {
	signature []byte
	deadline  time.Time
}

func (l *live) firstLease(ctx context.Context) error {
	// A node can restart with a certificate that the signer has yet to activate.
	// Only the first response can establish that this is a renewal candidate.
	prepared, err := l.requestLease(ctx, nil, true)
	if err != nil || prepared == nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, prepared.deadline)
	defer cancel()
	if _, err := l.requestLease(bounded, prepared.signature, false); err != nil {
		return err
	}
	if !l.writable || !time.Now().Before(l.leaseUntil) {
		return authorityFailure("first-lease")
	}
	return nil
}

func (l *live) lease(ctx context.Context) error {
	_, err := l.requestLease(ctx, nil, false)
	return err
}

func (l *live) requestLease(ctx context.Context, renewalSignature []byte, allowPrepare bool) (*preparedRenewal, error) {
	// A failed renewal must not leave an earlier lease usable.
	l.leaseUntil = time.Time{}
	head, err := l.Journal.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	seq := l.sequence.Add(1)
	now := time.Now()
	h := &workcodec.Heartbeat{SessionId: l.cp.SessionId, Sequence: seq, SentAt: workcodec.Timestamp(now),
		TrustGeneration: l.hello.TrustGeneration, EnrollmentGeneration: l.hello.EnrollmentGeneration,
		Writable: true, ReportProof: l.reportProof(head.Counter, seq), ObservationWatermarks: l.observationWatermarks(),
		RenewalLeaseSignature: renewalSignature}
	if err := l.sendReport(ctx, h, h.ReportProof); err != nil {
		return nil, err
	}
	var prepared *preparedRenewal
	err = l.await(ctx, agentwire.FrameAnswerWait, "lease-wait", func(m workcodec.Message) (bool, error) {
		if problem, ok := m.(*workcodec.ProtocolProblem); ok && problem.Code == "observe-only" {
			return true, l.problem(problem)
		}
		lease, ok := m.(*workcodec.SessionLease)
		if !ok {
			return false, nil
		}
		err := l.verifyLease(ctx, lease, seq, now)
		if err != nil && allowPrepare {
			prepared = l.verifyPreparedRenewal(ctx, lease, seq, now)
			if prepared != nil {
				return true, nil
			}
		}
		return true, err
	})
	return prepared, err
}

func (l *live) verifyPreparedRenewal(ctx context.Context, lease *workcodec.SessionLease, seq uint64, sent time.Time) *preparedRenewal {
	if lease.KeyId == "" || len(lease.Signature) != ed25519.SignatureSize {
		return nil
	}
	body, err := workcodec.RenewalLeasePrepareInput(lease)
	if err != nil || l.Verify(ctx, lease.KeyId, body, lease.Signature) != nil {
		return nil
	}
	deadline, err := l.leaseDeadline(lease, seq, sent)
	if err != nil {
		return nil
	}
	return &preparedRenewal{signature: lease.Signature, deadline: deadline}
}

func (l *live) verifyLease(ctx context.Context, lease *workcodec.SessionLease, seq uint64, sent time.Time) error {
	if err := l.verify(ctx, lease, lease.KeyId, lease.Signature); err != nil {
		return err
	}
	deadline, err := l.leaseDeadline(lease, seq, sent)
	if err != nil {
		return err
	}
	l.leaseUntil = deadline
	return nil
}

func (l *live) leaseDeadline(lease *workcodec.SessionLease, seq uint64, sent time.Time) (time.Time, error) {
	cp := l.cp
	if !l.writable || lease.Sequence != seq || lease.SessionId != cp.SessionId || lease.AgentId != cp.AgentId ||
		lease.TrustGeneration != cp.TrustGeneration || lease.EnrollmentGeneration != cp.EnrollmentGeneration ||
		lease.IssuedAt.CheckValid() != nil || lease.ExpiresAt.CheckValid() != nil {
		return time.Time{}, authorityFailure("lease-scope")
	}
	if lease.PolicyGeneration != cp.PolicyGeneration {
		return time.Time{}, authorityFailure("lease-policy")
	}
	now := time.Now()
	issued, expires := lease.IssuedAt.AsTime(), lease.ExpiresAt.AsTime()
	if err := l.time.validWindow(issued, expires, sent, now, 30*time.Second); err != nil {
		return time.Time{}, err
	}
	estimated, _ := l.time.estimate(now)
	// Add the conservative remaining duration to the local monotonic clock.
	deadline, sentDeadline := now.Add(expires.Sub(estimated)), sent.Add(expires.Sub(issued))
	if sentDeadline.Before(deadline) {
		return sentDeadline, nil
	}
	return deadline, nil
}
