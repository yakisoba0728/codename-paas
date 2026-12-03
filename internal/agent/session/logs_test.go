package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestSessionLogGrantUsesIndependentSignedReplay(t *testing.T) {
	s, _, _, _, _ := fakeSession()
	now := time.Now()
	pages := make(chan *agentwire.LogGap, 1)
	s.ReplayLogs = func(ctx context.Context, grant *agentwire.DataStreamGrant, deadline time.Time,
		sign func(context.Context, agentwire.Message) error,
	) error {
		if !deadline.Before(grant.ExpiresAt.AsTime()) {
			return errors.New("replay exceeded the trusted clock window")
		}
		page := &agentwire.LogGap{SpoolEpoch: grant.Cursor.SpoolEpoch, EndOffset: 1, Reason: agentwire.LogCapacity}
		if err := sign(ctx, page); err != nil {
			return err
		}
		pages <- page
		return nil
	}
	active := &live{
		Session: s, hello: s.Identity, writable: true, time: establish(now, now, now),
		cp: &workcodec.HelloResult{SessionId: sessionID, SessionChallenge: make([]byte, 32)},
	}
	grant := &agentwire.DataStreamGrant{
		SessionId: sessionID, AgentId: sessionID, TrustGeneration: 1, StreamId: reportID, KeyId: "work",
		Grant: make([]byte, 64), Cursor: &agentwire.SpoolCursor{SpoolEpoch: reportID},
		IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(20 * time.Second)),
	}
	if err := active.handle(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	page := receiveTest(t, pages)
	proof := page.ReportProof
	if proof == nil || proof.SessionId != sessionID || proof.AgentId != sessionID || proof.KeyId != "node" ||
		proof.ReportSequence != 1 || proof.JournalCounter != 1 || len(proof.Signature) != 64 {
		t.Fatal("replayed frame has no session-bound node proof")
	}
	receiveTest(t, active.logReplay)
	grant.SessionId = reportID
	if err := active.handle(t.Context(), grant); !errors.Is(err, ErrAuthority) {
		t.Fatalf("grant from another operations session: %v", err)
	}
}
