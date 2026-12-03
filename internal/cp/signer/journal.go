package signer

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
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
	raw := ports.WirePayload(input).Bytes()
	if len(raw) > 256*1024 {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	proof, err := workcodec.DecodeJournalReport(raw)
	if err != nil {
		return ports.JournalCheckpoint{}, trust.ErrDenied
	}
	var result ports.JournalCheckpoint
	var regression bool
	err = j.store.InJournal(ctx, ref, func(ctx context.Context, tx JournalTx) error {
		a, err := tx.JournalAuthority(ctx)
		if err != nil {
			return err
		}
		if err := a.verify(ref, proof, j.clock.Now()); err != nil {
			return err
		}
		if proof.Regression != nil {
			digest, err := a.VerifyRegression(proof.Regression, j.clock.Now())
			if err != nil {
				return err
			}
			regression = true
			return tx.HoldInstallation(ctx, digest)
		}
		result, err = a.nextHead(proof)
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

func (a JournalAuthority) verify(ref ports.AgentCheckpointRef, proof workcodec.JournalReport, now time.Time) error {
	if err := a.Installation.Check(ref.TrustGeneration); err != nil {
		return err
	}
	if !a.IdentityWriter.Trusted() || a.HeadWriter != trust.Signer || a.Identity.AgentID != ref.AgentID ||
		!a.Identity.Active(ref.TrustGeneration) || !a.Identity.CurrentValidAt(now) ||
		proof.SessionChallenge != work.Digest(a.Session.Challenge) ||
		!verifySessionProof(a.Identity, a.Session, proof.Report) {
		return trust.ErrDenied
	}
	return nil
}

func (a JournalAuthority) nextHead(proof workcodec.JournalReport) (ports.JournalCheckpoint, error) {
	next := ports.JournalCheckpoint{
		Instance: proof.Instance, Counter: proof.Report.JournalCounter, Digest: proof.Digest, PreviousDigest: proof.PreviousDigest,
	}
	if next.Instance == (work.ID{}) || next.Digest == (work.Digest{}) {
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

// VerifyRegression binds the previous signed evidence to the current signer-owned hello.
func (a JournalAuthority) VerifyRegression(proof *workcodec.HistoryRegressionProof, now time.Time) (work.Digest, error) {
	if proof == nil || !a.Key.validAt(a.Identity.InstallationID, a.Installation.Generation, now) {
		return work.Digest{}, trust.ErrDenied
	}
	hello, err := workcodec.DecodeHelloCheckpoint(ports.WirePayload(a.Hello).Bytes())
	if err != nil || !a.validFloor(hello.CommittedFloor) || hello.SessionID != a.Session.Ref.SessionID ||
		hello.SessionChallenge != work.Digest(a.Session.Challenge) || !now.Before(hello.ExpiresAt) {
		return work.Digest{}, trust.ErrDenied
	}
	digest := sha256.Sum256(hello.Evidence.Input)
	floor := proof.Previous
	if prior := floor.Envelope; prior != nil &&
		(prior.InstallationID != a.Identity.InstallationID || prior.OrganizationID != a.Identity.OrganizationID ||
			prior.TargetID != a.Identity.TargetID || int32(prior.TargetKind) != int32(a.Identity.Kind)) {
		return work.Digest{}, trust.ErrDenied
	}
	if digest != proof.HelloSigningDigest || !a.validFloor(floor) ||
		floor.LastReceiptSequence != proof.LastReceiptSequence || !slices.Equal(floor.Watermarks, proof.Watermarks) ||
		!belowFloor(hello.CommittedFloor, floor) {
		return work.Digest{}, trust.ErrDenied
	}
	return digest, nil
}

func (a JournalAuthority) validFloor(floor workcodec.CommittedFloor) bool {
	return floor.KeyID == a.Key.ID && floor.AgentID == a.Identity.AgentID &&
		floor.TrustGeneration == a.Identity.TrustGeneration &&
		floor.EnrollmentGeneration == a.Identity.EnrollmentGeneration &&
		verifySignature(a.Key.Public, floor.Evidence)
}

func belowFloor(current, previous workcodec.CommittedFloor) bool {
	if previous.Envelope == nil {
		return regressed(current, previous)
	}
	want := previous.Watermarks[0]
	for _, actual := range current.Watermarks {
		if actual.ResourceID == want.ResourceID {
			return actual.Generation < want.Generation
		}
	}
	return false
}

func regressed(current, previous workcodec.CommittedFloor) bool {
	if current.LastReceiptSequence < previous.LastReceiptSequence {
		return true
	}
	marks := make(map[work.ID]work.Generation, len(current.Watermarks))
	for _, mark := range current.Watermarks {
		marks[mark.ResourceID] = mark.Generation
	}
	for _, floor := range previous.Watermarks {
		if marks[floor.ResourceID] < floor.Generation {
			return true
		}
	}
	return false
}
