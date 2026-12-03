package agentwire

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/workcodec"
)

func TestLogProofBindsGrantAndPage(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	grant := &DataStreamGrant{
		SessionId: testID, AgentId: testID, StreamId: testID, ApplicationId: testID,
		TrustGeneration: 1, KeyId: "fixture-key",
		IssuedAt: workcodec.Timestamp(now), ExpiresAt: workcodec.Timestamp(now.Add(time.Minute)),
		Cursor: &SpoolCursor{SpoolEpoch: testID},
	}
	input, err := workcodec.SigningInput(grant)
	if err != nil {
		t.Fatal(err)
	}
	grant.Grant = ed25519.Sign(private, input)
	if err := VerifyLogGrantSignature(grant, public); err != nil {
		t.Fatal(err)
	}
	grant.Cursor.NextOffset++
	if err := VerifyLogGrantSignature(grant, public); !errors.Is(err, ErrFrame) {
		t.Fatalf("modified grant cursor was accepted: %v", err)
	}

	page := &LogGap{SpoolEpoch: testID, EndOffset: 2, Reason: LogCapacity}
	challenge := make([]byte, 32)
	challenge[0] = 1
	proof := &workcodec.ReportProof{AgentId: testID, SessionId: testID, KeyId: grant.KeyId,
		ReportSequence: 1, SessionChallenge: challenge}
	if err := SetLogProof(page, proof); err != nil {
		t.Fatal(err)
	}
	input, err = workcodec.SigningInput(page)
	if err != nil {
		t.Fatal(err)
	}
	proof.Signature = ed25519.Sign(private, input)
	if err := VerifyLogSignature(page, public, testID, testID, grant.KeyId, challenge); err != nil {
		t.Fatal(err)
	}
	page.EndOffset++
	if err := VerifyLogSignature(page, public, testID, testID, grant.KeyId, challenge); !errors.Is(err, ErrFrame) {
		t.Fatalf("modified log gap was accepted: %v", err)
	}
}
