package operations

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type ReceiptInbox interface {
	WithReceipt(context.Context, ports.TenantScope, func(context.Context, ports.TenantTx, []byte) error) (bool, error)
}

type receiptRows interface {
	RecordNodeReceipt(context.Context, ports.LeaseFence, ports.StepReceipt, ports.VerifiedReport,
		ports.ID, string, uint64, uint64, string, []byte, []byte) error
}

// VerifiedReceipt contains the claims and canonical evidence extracted after verification.
type VerifiedReceipt struct {
	Fence            ports.LeaseFence
	Receipt          ports.StepReceipt
	Report           ports.VerifiedReport
	Phase            string
	TargetID         ports.ID
	EnvelopeSequence uint64
	Counter          uint64
	KeyID            string
	SigningBytes     []byte
	Signature        []byte
}

type ReceiptVerifier interface {
	// VerifyReceipt checks the node key, session, challenge and report sequence.
	// AGENT003 denotes invalid evidence. Availability errors keep the frame pending.
	VerifyReceipt(context.Context, ports.ID, []byte) (VerifiedReceipt, error)
}

type ReceiptProcessor struct {
	Inbox     ReceiptInbox
	Verifier  ReceiptVerifier
	Inventory func(context.Context, ports.TenantTx, []byte) (bool, error)
}

func (p ReceiptProcessor) Process(ctx context.Context, scope ports.TenantScope) (bool, error) {
	if p.Inbox == nil || p.Verifier == nil {
		return false, errcode.REQ006
	}
	return p.Inbox.WithReceipt(ctx, scope, func(ctx context.Context, tx ports.TenantTx, frame []byte) error {
		if p.Inventory != nil {
			if handled, err := p.Inventory(ctx, tx, frame); handled || err != nil {
				return err
			}
		}
		verified, err := p.Verifier.VerifyReceipt(ctx, scope.Ref().OrganizationID, frame)
		if err != nil {
			return err
		}
		rows, ok := tx.(receiptRows)
		if !ok {
			return errcode.PLATFORM001
		}
		err = rows.RecordNodeReceipt(ctx, verified.Fence, verified.Receipt, verified.Report,
			verified.TargetID, verified.Phase, verified.EnvelopeSequence, verified.Counter, verified.KeyID, verified.SigningBytes, verified.Signature)
		if errors.Is(err, errcode.RES001) || errors.Is(err, errcode.REQ006) {
			return errcode.AGENT003
		}
		return err
	})
}
