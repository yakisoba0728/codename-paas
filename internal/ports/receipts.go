package ports

import (
	"context"
	"crypto/ed25519"

	"github.com/codename-dev/codename/internal/platform/work"
)

type VerifiedReceipt struct {
	Fence            LeaseFence
	Receipt          StepReceipt
	Report           VerifiedReport
	Phase            string
	TargetID         ID
	EnvelopeSequence uint64
	Counter          uint64
	KeyID            string
	SigningBytes     []byte
	Signature        []byte
}

type ReceiptAuthority struct {
	Session   AgentSessionRef
	PublicKey [ed25519.PublicKeySize]byte
	KeyID     string
	Challenge work.Digest
	TargetID  ID
	Resource  work.ResourceRef
	Route     bool
	Build     bool
}

type ReceiptLookup struct {
	OperationID                                               OperationID
	AgentID, TargetID, SessionID                              ID
	Step                                                      work.StepNumber
	EnvelopeSequence, ReportSequence                          uint64
	WorkDigest                                                Digest
	TrustGeneration, EnrollmentGeneration, ResourceGeneration work.Generation
	LeaseFence, ResourceFence                                 work.ResourceFence
	Attempt                                                   uint32
	Phase                                                     string
}

type ReceiptAuthorities interface {
	ReceiptAuthority(context.Context, ID, ReceiptLookup) (ReceiptAuthority, error)
}
