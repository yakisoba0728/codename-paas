package session

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type LogReplay func(context.Context, *agentwire.DataStreamGrant, time.Time, func(context.Context, agentwire.Message) error) error

func (l *live) replayLogs(ctx context.Context, grant *agentwire.DataStreamGrant) error {
	if l.ReplayLogs == nil || !l.writable {
		return nil
	}
	now := time.Now()
	if grant.SessionId != l.cp.SessionId || grant.AgentId != l.hello.AgentId || grant.TrustGeneration != l.hello.TrustGeneration ||
		grant.StreamId == "" || grant.Cursor == nil || grant.IssuedAt.CheckValid() != nil || grant.ExpiresAt.CheckValid() != nil {
		return authorityFailure("log-grant")
	}
	expires := grant.ExpiresAt.AsTime()
	if err := l.time.validWindow(grant.IssuedAt.AsTime(), expires, now, now, time.Minute); err != nil {
		return err
	}
	if err := l.verify(ctx, grant, grant.KeyId, grant.Grant); err != nil {
		return err
	}
	select {
	case <-l.logReplay:
		l.logReplay = nil
	default:
		if l.logReplay != nil {
			return nil
		}
	}
	latest, _ := l.time.estimate(now)
	deadline := now.Add(expires.Sub(latest))
	done := make(chan struct{})
	l.logReplay = done
	go func() {
		defer close(done)
		stream, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		// The spool retains every page lacking a durable ACK for the next grant.
		_ = l.ReplayLogs(stream, grant, deadline, l.signLog)
	}()
	return nil
}

func (l *live) signLog(ctx context.Context, frame agentwire.Message) error {
	head, err := l.Journal.Snapshot(ctx)
	if err != nil {
		return err
	}
	proof := l.reportProof(head.Counter, l.sequence.Add(1))
	if err := agentwire.SetLogProof(frame, proof); err != nil {
		return err
	}
	input, err := workcodec.SigningInput(frame)
	if err != nil {
		return err
	}
	proof.Signature, err = l.Sign(ctx, input)
	return err
}
