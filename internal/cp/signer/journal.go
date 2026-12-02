package signer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

type JournalStore interface {
	InJournal(context.Context, ports.AgentCheckpointRef, func(context.Context, JournalTx) error) error
}

type JournalTx interface {
	JournalAuthority(context.Context) (JournalAuthority, error)
	AdvanceJournal(context.Context, ports.JournalCheckpoint) error
	HoldInstallation(context.Context, work.Digest) error
}

type JournalAuthority struct {
	Installation   trust.InstallState
	IdentityWriter trust.Writer
	Identity       trust.Identity
	Session        ReportSession
	HeadWriter     trust.Writer
	Head           ports.JournalCheckpoint
	Hello          ports.SignedCheckpoint
	Key            KeyRecord
}

type Journal struct {
	store JournalStore
	clock Clock
}

func NewJournal(store JournalStore, clock Clock) (*Journal, error) {
	if store == nil || clock == nil {
		return nil, trust.ErrDenied
	}
	return &Journal{store: store, clock: clock}, nil
}

func (j *Journal) VerifyAndAdvanceJournal(ctx context.Context, ref ports.AgentCheckpointRef, input ports.SignedJournalProof) (ports.JournalCheckpoint, error) {
	if ref.AgentID == (work.ID{}) || ref.TrustGeneration == 0 {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	var proof agentv1.JournalProof
	raw := ports.WirePayload(input).Bytes()
	if len(raw) > 256*1024 || workcodec.Decode(raw, &proof) != nil {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	var result ports.JournalCheckpoint
	var regression bool
	err := j.store.InJournal(ctx, ref, func(ctx context.Context, tx JournalTx) error {
		a, err := tx.JournalAuthority(ctx)
		if err != nil {
			return err
		}
		if err := a.verify(ref, &proof, j.clock.Now()); err != nil {
			return err
		}
		if proof.HistoryRegression != nil {
			digest, err := a.verifyRegression(proof.HistoryRegression, j.clock.Now())
			if err != nil {
				return err
			}
			regression = true
			return tx.HoldInstallation(ctx, digest)
		}
		result, err = a.nextHead(&proof)
		if err != nil || result == a.Head {
			return err
		}
		return tx.AdvanceJournal(ctx, result)
	})
	if err != nil {
		return ports.JournalCheckpoint{}, err
	}
	if regression {
		return ports.JournalCheckpoint{}, trust.ErrHistoryRegressed
	}
	return result, nil
}

func (a JournalAuthority) verify(ref ports.AgentCheckpointRef, proof *agentv1.JournalProof, now time.Time) error {
	if err := a.Installation.Check(ref.TrustGeneration); err != nil {
		return err
	}
	if !a.IdentityWriter.Trusted() || a.HeadWriter != trust.Signer || a.Identity.AgentID != ref.AgentID ||
		!a.Identity.Active(ref.TrustGeneration) || !a.Identity.CurrentValidAt(now) ||
		!bytes.Equal(proof.SessionChallenge, a.Session.Challenge[:]) ||
		!verifyReportProof(a.Identity, a.Session, proof, proof.ReportProof) {
		return trust.ErrDenied
	}
	return nil
}

func (a JournalAuthority) nextHead(proof *agentv1.JournalProof) (ports.JournalCheckpoint, error) {
	instance, err := work.ParseID(proof.JournalInstance)
	if err != nil || instance == (work.ID{}) || len(proof.JournalDigest) != sha256.Size ||
		len(proof.PreviousJournalDigest) != sha256.Size {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	next := ports.JournalCheckpoint{
		Instance: instance, Counter: proof.ReportProof.JournalCounter,
		Digest: work.Digest(proof.JournalDigest), PreviousDigest: work.Digest(proof.PreviousJournalDigest),
	}
	if next.Digest == (work.Digest{}) {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	if next == a.Head || (a.Head == (ports.JournalCheckpoint{}) && next.Counter == 0 && next.PreviousDigest == (work.Digest{})) {
		return next, nil
	}
	if next.Instance != a.Head.Instance || next.Counter <= a.Head.Counter || next.Counter-a.Head.Counter != 1 ||
		next.PreviousDigest != a.Head.Digest {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	return next, nil
}

func (a JournalAuthority) verifyRegression(proof *agentv1.HistoryRegression, now time.Time) (work.Digest, error) {
	key := a.Key
	if !key.validAt(a.Identity.InstallationID, a.Installation.Generation, now) ||
		len(proof.HelloSigningDigest) != sha256.Size {
		return work.Digest{}, trust.ErrDenied
	}
	var hello agentv1.HelloResult
	if workcodec.Decode(ports.WirePayload(a.Hello).Bytes(), &hello) != nil || !a.validHello(&hello) ||
		hello.SessionId != a.Session.Ref.SessionID.String() || !bytes.Equal(hello.SessionChallenge, a.Session.Challenge[:]) ||
		!now.Before(hello.CheckpointProof.ExpiresAt.AsTime()) {
		return work.Digest{}, trust.ErrDenied
	}
	body, err := workcodec.SigningInput(&hello)
	if err != nil {
		return work.Digest{}, err
	}
	digest := sha256.Sum256(body)
	if digest != work.Digest(proof.HelloSigningDigest) {
		return work.Digest{}, trust.ErrDenied
	}
	sequence, marks, ok := a.previousFloor(proof)
	if !ok || sequence != proof.LastReceiptSequence || !sameWatermarks(marks, proof.ResourceWatermarks) ||
		!regressed(&hello, sequence, marks) {
		return work.Digest{}, trust.ErrDenied
	}
	return digest, nil
}

func (a JournalAuthority) previousFloor(proof *agentv1.HistoryRegression) (uint64, []*agentv1.ResourceWatermark, bool) {
	if prior := proof.GetPreviousCheckpoint(); prior != nil && a.validHello(prior) {
		return prior.LastReceiptSequence, prior.ResourceWatermarks, true
	}
	ack := proof.GetPreviousAck()
	if ack != nil && ack.KeyId == a.Key.ID && ack.AgentId == a.Identity.AgentID.String() &&
		ack.TrustGeneration == uint64(a.Identity.TrustGeneration) &&
		ack.EnrollmentGeneration == uint64(a.Identity.EnrollmentGeneration) &&
		verifyMessage(a.Key.Public, ack, ack.Signature) {
		return ack.CommittedReportSequence, ack.ResourceWatermarks, true
	}
	return 0, nil, false
}

func (a JournalAuthority) validHello(hello *agentv1.HelloResult) bool {
	proof := hello.CheckpointProof
	return proof != nil && proof.ExpiresAt != nil && len(proof.ClientNonce) == sha256.Size && hello.ProtocolVersion == 1 &&
		proof.KeyId == a.Key.ID && hello.AgentId == a.Identity.AgentID.String() &&
		hello.TrustGeneration == uint64(a.Identity.TrustGeneration) &&
		hello.EnrollmentGeneration == uint64(a.Identity.EnrollmentGeneration) &&
		verifyMessage(a.Key.Public, hello, proof.Signature)
}

func sameWatermarks(left, right []*agentv1.ResourceWatermark) bool {
	if len(left) != len(right) {
		return false
	}
	for i, mark := range left {
		if mark.ResourceId != right[i].ResourceId || mark.MaxGeneration != right[i].MaxGeneration {
			return false
		}
	}
	return true
}

func regressed(hello *agentv1.HelloResult, sequence uint64, marks []*agentv1.ResourceWatermark) bool {
	if hello.LastReceiptSequence < sequence {
		return true
	}
	current := make(map[string]uint64, len(hello.ResourceWatermarks))
	for _, mark := range hello.ResourceWatermarks {
		current[mark.ResourceId] = mark.MaxGeneration
	}
	for _, floor := range marks {
		if current[floor.ResourceId] < floor.MaxGeneration {
			return true
		}
	}
	return false
}
