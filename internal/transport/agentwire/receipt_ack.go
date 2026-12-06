package agentwire

import "time"

// ReceiptAckWait is how long the gateway waits for the worker to commit a
// receipt and the signer to sign its ack (D-055 2항). The node sends the
// receipt again on its next session when no ack comes.
const ReceiptAckWait = 12 * time.Second

// The gateway answers each frame that the node waits on within a fixed
// bound from reading it: with the answer, or by ending the session (as
// unavailable when no check reached a decision). The bound covers every
// session check, the inbox insert, the ack wait, the check again, the write
// of the answer and the session close the gateway makes before the end of
// the stream leaves it.
//
// The node waits longer than that bound by AnswerSlack, so the gateway's
// unavailable end reaches the node before the node gives up. A node that
// still hears nothing in its wait (a frame queued behind another one, a
// stalled transport) ends the session as one the CP left undecided and
// connects again; it never reads the silence as a refusal.
const (
	// ReceiptAnswerBound is the gateway's bound for a receipt.
	ReceiptAnswerBound = 27 * time.Second
	// FrameAnswerBound is the gateway's bound for a heartbeat.
	FrameAnswerBound = 15 * time.Second
	// AnswerSlack covers transit and scheduling between the two ends.
	AnswerSlack = 3 * time.Second
	// ReceiptAnswerWait is how long the node waits for a receipt's ack.
	ReceiptAnswerWait = ReceiptAnswerBound + AnswerSlack
	// FrameAnswerWait is how long the node waits for a heartbeat's lease.
	FrameAnswerWait = FrameAnswerBound + AnswerSlack
)
