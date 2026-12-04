package recovery

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrCheckpoint = errors.New("recovery checkpoint chain could not be verified")

const checkpointPurpose = "codename/recovery-checkpoint/1\x00"

type EventKind string

const (
	TokenRevoked           EventKind = "token-revoked"
	SessionRevoked         EventKind = "session-revoked"
	CertificateRevoked     EventKind = "certificate-revoked"
	ProviderRevoked        EventKind = "provider-revoked"
	AccountDisabled        EventKind = "account-disabled"
	AccountDeleted         EventKind = "account-deleted"
	RoleRemoved            EventKind = "role-removed"
	TrustAdvanced          EventKind = "trust-advanced"
	DestinationMoved       EventKind = "destination-moved"
	CheckpointKeyDelegated EventKind = "checkpoint-key-delegated"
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
	PublicKey string `json:"public_key,omitempty"`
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

// SignCheckpointDelegation adds the public key bound by the recovery-signed subject.
func SignCheckpointDelegation(previous Head, installation work.ID, generation work.Generation, public ed25519.PublicKey,
	at time.Time, sign func([]byte) ([]byte, error)) (Checkpoint, error) {
	if len(public) != ed25519.PublicKeySize {
		return Checkpoint{}, ErrCheckpoint
	}
	subject, err := (SubjectKey{Kind: SubjectCheckpointKey, ID: installation, CheckpointKey: sha256.Sum256(public)}).Ref()
	if err != nil {
		return Checkpoint{}, err
	}
	entry, err := SignCheckpoint(previous, installation, generation, CheckpointKeyDelegated, subject, at, sign)
	if err != nil {
		return Checkpoint{}, err
	}
	entry.PublicKey = hex.EncodeToString(public)
	return entry, nil
}

// DelegatedPublicKey checks the advisory public key against the signed key ID.
func (c Checkpoint) DelegatedPublicKey() (ed25519.PublicKey, bool) {
	subject, err := ParseSubjectRef(string(c.Subject))
	if c.Kind != CheckpointKeyDelegated || err != nil || !subject.matches(c.Kind, c.Installation) || len(c.PublicKey) != 64 {
		return nil, false
	}
	public, err := hex.DecodeString(c.PublicKey)
	if err != nil || hex.EncodeToString(public) != c.PublicKey || sha256.Sum256(public) != subject.CheckpointKey {
		return nil, false
	}
	return ed25519.PublicKey(public), true
}

// A delegation is active only at the head where the verifier proved it.
type CheckpointVerifier struct {
	installation work.ID
	head         Head
	recovery     ed25519.PublicKey
	delegated    ed25519.PublicKey
}

func NewCheckpointVerifier(installation work.ID, base Head, key ed25519.PublicKey) (CheckpointVerifier, error) {
	if installation == (work.ID{}) || len(key) != ed25519.PublicKeySize || !base.valid() {
		return CheckpointVerifier{}, ErrCheckpoint
	}
	return CheckpointVerifier{installation: installation, head: base, recovery: key}, nil
}

func (v CheckpointVerifier) Initialized() bool { return v.installation != (work.ID{}) }

func (v CheckpointVerifier) Head() Head { return v.head }

func (v CheckpointVerifier) OnlineKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), v.delegated...)
}

func (v *CheckpointVerifier) Accept(entry Checkpoint) error {
	_, err := v.AcceptSigner(entry)
	return err
}

// AcceptSigner advances the verified head and returns the public key that signed the entry.
func (v *CheckpointVerifier) AcceptSigner(entry Checkpoint) (ed25519.PublicKey, error) {
	signer := v.recovery
	if entry.Kind == CheckpointKeyDelegated {
		public, ok := entry.DelegatedPublicKey()
		if !ok || public.Equal(v.recovery) || !entry.verify(v.installation, v.head, v.recovery) {
			return nil, ErrCheckpoint
		}
		v.delegated = public
	} else if entry.PublicKey != "" {
		return nil, ErrCheckpoint
	} else if entry.verify(v.installation, v.head, v.recovery) {
		if entry.Kind == TrustAdvanced {
			v.delegated = nil
		}
	} else if len(v.delegated) == 0 || !entry.IsDenial() || entry.Generation != v.head.Generation ||
		!entry.verify(v.installation, v.head, v.delegated) {
		return nil, ErrCheckpoint
	} else {
		signer = v.delegated
	}
	v.head = entry.Head
	return signer, nil
}

func (c Checkpoint) IsDenial() bool {
	switch c.Kind {
	case TokenRevoked, SessionRevoked, CertificateRevoked, ProviderRevoked, AccountDisabled, AccountDeleted, RoleRemoved:
		return true
	case TrustAdvanced, DestinationMoved, CheckpointKeyDelegated:
		return false
	}
	return false
}

// VerifyChain compares the complete suffix to a head obtained independently of the backup.
func VerifyChain(installation work.ID, base, expected Head, entries []Checkpoint, key ed25519.PublicKey) error {
	verifier, err := NewCheckpointVerifier(installation, base, key)
	if err != nil {
		return err
	}
	return verifier.Verify(expected, entries)
}

func (v CheckpointVerifier) Verify(expected Head, entries []Checkpoint) error {
	if !expected.valid() || expected.Sequence == 0 {
		return ErrCheckpoint
	}
	for _, entry := range entries {
		if err := v.Accept(entry); err != nil {
			return err
		}
	}
	if v.head != expected {
		return ErrCheckpoint
	}
	return nil
}

// MatchesHead authenticates a remote copy of an independently trusted head.
func (c Checkpoint) MatchesHead(installation work.ID, expected Head, key ed25519.PublicKey) bool {
	if c.Kind == CheckpointKeyDelegated {
		if _, ok := c.DelegatedPublicKey(); !ok {
			return false
		}
	} else if c.PublicKey != "" {
		return false
	}
	return installation != (work.ID{}) && c.Installation == installation &&
		expected.Sequence != 0 && expected.valid() && c.Head == expected && c.digest() == expected.Digest &&
		len(key) == ed25519.PublicKeySize && ed25519.Verify(key, c.signingInput(), c.Signature)
}

func (c Checkpoint) verify(installation work.ID, base Head, key ed25519.PublicKey) bool {
	return c.follows(installation, base) && c.digest() == c.Digest &&
		ed25519.Verify(key, c.signingInput(), c.Signature)
}
