package session

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/workcodec"
)

type ackRecordingJournal struct {
	*memoryJournal
	ack *workcodec.ReceiptAck
}

func (j *ackRecordingJournal) ConfirmAck(_ context.Context, ack *workcodec.ReceiptAck) error {
	j.ack = ack
	return nil
}

func TestReceiptAcknowledgementBindsSessionAndDurableReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*workcodec.ReceiptAck)
	}{
		{"accepted", nil},
		{"agent", func(a *workcodec.ReceiptAck) { a.AgentId = reportID }},
		{"session", func(a *workcodec.ReceiptAck) { a.SessionId = sessionID }},
		{"challenge", func(a *workcodec.ReceiptAck) { a.SessionChallenge = make([]byte, 32) }},
		{"trust generation", func(a *workcodec.ReceiptAck) { a.TrustGeneration++ }},
		{"enrollment generation", func(a *workcodec.ReceiptAck) { a.EnrollmentGeneration++ }},
		{"report sequence", func(a *workcodec.ReceiptAck) { a.CommittedReportSequence = 0 }},
		{"operation", func(a *workcodec.ReceiptAck) { a.OperationId = sessionID }},
		{"step", func(a *workcodec.ReceiptAck) { a.Step++ }},
		{"sequence", func(a *workcodec.ReceiptAck) { a.Sequence++ }},
		{"receipt phase", func(a *workcodec.ReceiptAck) { a.ReceiptPhase = workcodec.Rejected }},
		{"work digest", func(a *workcodec.ReceiptAck) { a.WorkDigest = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, journal, _, _ := fakeSession()
			recorder := &ackRecordingJournal{memoryJournal: journal}
			s.Journal = recorder
			cp := &workcodec.HelloResult{AgentId: sessionID, SessionId: reportID, SessionChallenge: make([]byte, 32),
				TrustGeneration: s.Identity.TrustGeneration, EnrollmentGeneration: s.Identity.EnrollmentGeneration}
			cp.SessionChallenge[0] = 1
			l := live{Session: s, cp: cp, hello: s.Identity}
			ack := testAck(cp, journal.reports[0])
			var want error
			if tc.change != nil {
				tc.change(ack)
				want = ErrAuthority
			}
			err := l.ack(t.Context(), ack)
			if !errors.Is(err, want) || (recorder.ack == ack) != (want == nil) {
				t.Fatalf("acknowledgement = %v, confirmed = %t, want %v", err, recorder.ack != nil, want)
			}
		})
	}
}
