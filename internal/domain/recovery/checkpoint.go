package recovery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrCheckpoint = errors.New("recovery checkpoint chain could not be verified")

const checkpointPurpose = "codename/recovery-checkpoint/1\x00"

type EventKind string

const (
	TokenRevoked       EventKind = "token-revoked"
	SessionRevoked     EventKind = "session-revoked"
	CertificateRevoked EventKind = "certificate-revoked"
	ProviderRevoked    EventKind = "provider-revoked"
	AccountDisabled    EventKind = "account-disabled"
	AccountDeleted     EventKind = "account-deleted"
	RoleRemoved        EventKind = "role-removed"
	TrustAdvanced      EventKind = "trust-advanced"
	DestinationMoved   EventKind = "destination-moved"
)

type Head struct {
	Sequence   uint64
	Generation work.Generation
	Digest     work.Digest
}

func (h Head) valid() bool {
	if h.Sequence == 0 {
		return h == (Head{})
	}
	return h.Sequence <= math.MaxInt64 && h.Generation > 0 && h.Generation <= math.MaxInt64 && h.Digest != (work.Digest{})
}

type Checkpoint struct {
	Installation work.ID
	Head
	Kind      EventKind
	Subject   SubjectRef `json:"subject_ref"`
	At        time.Time
	Previous  work.Digest
	Signature []byte
}

func (c Checkpoint) digest() work.Digest {
	buf := append([]byte{}, c.Installation[:]...)
	buf = binary.BigEndian.AppendUint64(buf, c.Sequence)
	buf = binary.BigEndian.AppendUint64(buf, uint64(c.Generation))
	buf = binary.AppendUvarint(buf, uint64(len(c.Kind)))
	buf = append(buf, c.Kind...)
	buf = binary.AppendUvarint(buf, uint64(len(c.Subject)))
	buf = append(buf, c.Subject...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(c.At.UnixMicro()))
	buf = append(buf, c.Previous[:]...)
	return sha256.Sum256(buf)
}

func (c Checkpoint) follows(installation work.ID, previous Head) bool {
	if c.Installation != installation || installation == (work.ID{}) ||
		c.At.IsZero() || c.At.Year() < 1 || c.At.Year() > 9999 || c.At.Nanosecond()%1000 != 0 ||
		c.Sequence == 0 || !c.valid() || !previous.valid() ||
		c.Sequence != previous.Sequence+1 || c.Previous != previous.Digest || c.Generation < previous.Generation {
		return false
	}
	key, err := ParseSubjectRef(string(c.Subject))
	if err != nil || !key.matches(c.Kind, installation) {
		return false
	}
	if c.Kind == TrustAdvanced {
		return c.Generation > previous.Generation
	}
	return previous.Sequence == 0 || c.Generation == previous.Generation
}

func SignCheckpoint(previous Head, installation work.ID, generation work.Generation, kind EventKind, subject SubjectRef,
	at time.Time, sign func([]byte) ([]byte, error)) (Checkpoint, error) {
	if len(subject) > maxSubjectRefBytes {
		return Checkpoint{}, ErrCheckpoint
	}
	entry := Checkpoint{
		Installation: installation, Head: Head{Sequence: previous.Sequence + 1, Generation: generation},
		Kind: kind, Subject: subject, At: at.UTC().Truncate(time.Microsecond), Previous: previous.Digest,
	}
	entry.Digest = entry.digest()
	if sign == nil || !entry.follows(installation, previous) {
		return Checkpoint{}, ErrCheckpoint
	}
	signature, err := sign(entry.signingInput())
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Checkpoint{}, ErrCheckpoint
	}
	entry.Signature = signature
	return entry, nil
}

func (c Checkpoint) signingInput() []byte {
	return append([]byte(checkpointPurpose), c.Digest[:]...)
}

// VerifyChain compares the complete suffix to a head obtained independently of the backup.
func VerifyChain(installation work.ID, base, expected Head, entries []Checkpoint, key ed25519.PublicKey) error {
	if installation == (work.ID{}) || len(key) != ed25519.PublicKeySize || !base.valid() || !expected.valid() || expected.Sequence == 0 {
		return ErrCheckpoint
	}
	for _, entry := range entries {
		if !entry.verify(installation, base, key) {
			return ErrCheckpoint
		}
		base = entry.Head
	}
	if base != expected {
		return ErrCheckpoint
	}
	return nil
}

// MatchesHead authenticates a remote copy of an independently trusted head.
func (c Checkpoint) MatchesHead(installation work.ID, expected Head, key ed25519.PublicKey) bool {
	return installation != (work.ID{}) && c.Installation == installation &&
		expected.Sequence != 0 && expected.valid() && c.Head == expected && c.digest() == expected.Digest &&
		len(key) == ed25519.PublicKeySize && ed25519.Verify(key, c.signingInput(), c.Signature)
}

func (c Checkpoint) verify(installation work.ID, base Head, key ed25519.PublicKey) bool {
	return c.follows(installation, base) && c.digest() == c.Digest &&
		ed25519.Verify(key, c.signingInput(), c.Signature)
}
