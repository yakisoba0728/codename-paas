package secretfiles

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type Identity struct {
	InstallationID       work.ID
	OrganizationID       work.ID
	AgentID              work.ID
	EnrollmentGeneration work.Generation
}

type Node struct {
	mu       sync.Mutex
	identity Identity
	key      *age.X25519Identity
	keyID    work.Digest
	revoked  bool
}

func (*Node) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte("[REDACTED]")) }

func NewNode(identity Identity, publicKey [32]byte, privateKey secretvalue.Value) (*Node, error) {
	if identity.InstallationID == (work.ID{}) || identity.OrganizationID == (work.ID{}) ||
		identity.AgentID == (work.ID{}) || identity.EnrollmentGeneration == 0 {
		return nil, ErrDelivery
	}
	key, err := parseIdentity(publicKey, privateKey)
	if err != nil {
		return nil, err
	}
	return &Node{identity: identity, key: key, keyID: sha256.Sum256(publicKey[:])}, nil
}

// ReplaceKey is called after the new binding is confirmed by the control plane.
func (n *Node) ReplaceKey(previous work.Digest, generation work.Generation, publicKey [32]byte, privateKey secretvalue.Value) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.revoked || previous != n.keyID || generation < n.identity.EnrollmentGeneration {
		return ErrDelivery
	}
	key, err := parseIdentity(publicKey, privateKey)
	if err != nil {
		return err
	}
	n.identity.EnrollmentGeneration = generation
	n.key, n.keyID = key, sha256.Sum256(publicKey[:])
	return nil
}

func (n *Node) Revoke() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.revoked, n.key, n.keyID = true, nil, work.Digest{}
}

func parseIdentity(publicKey [32]byte, privateKey secretvalue.Value) (*age.X25519Identity, error) {
	public, err := ecdh.X25519().NewPublicKey(publicKey[:])
	if err != nil {
		return nil, ErrDelivery
	}
	//lint:ignore SA1019 D-069 uses the registered X25519 wire key.
	//nolint:staticcheck // D-069 uses the registered X25519 wire key.
	recipient, err := plugin.EncodeX25519Recipient(public)
	if err != nil {
		return nil, ErrDelivery
	}
	var key *age.X25519Identity
	if err := privateKey.Reveal(func(raw []byte) error {
		var parseErr error
		key, parseErr = age.ParseX25519Identity(string(raw))
		return parseErr
	}); err != nil || key.Recipient().String() != recipient {
		return nil, ErrDelivery
	}
	return key, nil
}

// BindingEncoder encodes canonical codename.agent.v1.SecretDeliveryBinding.
type BindingEncoder func(work.WorkKey, work.ID, work.Generation, work.Digest, work.ID, work.ID, string) ([]byte, error)

type Action struct {
	resource    work.ResourceRef
	entry       Entry
	destination string
	keyID       work.Digest
	secretID    work.ID
	versionID   work.ID
	purpose     string
	ciphertext  []byte
}

// NewAction projects signed DeliverSecret fields after the verifier checks canonical
// input and signature. The executor uses this same action in the verified envelope.
func NewAction(resource work.ResourceRef, key, destination string, compat bool, keyID work.Digest, secretID, versionID work.ID, purpose string, ciphertext []byte) (Action, error) {
	entry, err := NewEntry(key, compat)
	if err != nil || destination == "" || purpose == "" || purpose == "registry-pull" || keyID == (work.Digest{}) ||
		secretID == (work.ID{}) || versionID == (work.ID{}) || len(ciphertext) == 0 || len(ciphertext) > 128*1024 {
		return Action{}, ErrDelivery
	}
	return Action{
		resource: resource, entry: entry, destination: destination, keyID: keyID,
		secretID: secretID, versionID: versionID, purpose: purpose, ciphertext: bytes.Clone(ciphertext),
	}, nil
}

func (a Action) Kind() work.ActionKind      { return work.ActionDeliverSecret }
func (a Action) Resource() work.ResourceRef { return a.resource }

// DeliverVerified takes the enrollment generation checked by the envelope verifier.
func (n *Node) DeliverVerified(ctx context.Context, verified runtime.VerifiedEnvelope, generation work.Generation, volume *Volume, encode BindingEncoder) (Entry, error) {
	action, ok := verified.Action().(Action)
	if !ok || volume == nil || encode == nil || action.destination != volume.destination {
		return Entry{}, ErrDelivery
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return Entry{}, err
	}
	key, target := verified.Key(), verified.Target()
	if n.key == nil || generation != n.identity.EnrollmentGeneration || action.keyID != n.keyID ||
		target.AgentID != n.identity.AgentID || key.InstallationID != n.identity.InstallationID ||
		key.OrganizationID != n.identity.OrganizationID {
		return Entry{}, ErrDelivery
	}
	header, err := encode(key, target.AgentID, generation, action.keyID, action.secretID, action.versionID, action.purpose)
	if err != nil || len(header) == 0 || len(header) > 1024 {
		return Entry{}, ErrDelivery
	}
	if err := action.openInto(n.key, header, volume); err != nil {
		return Entry{}, err
	}
	return action.entry, nil
}

func (a Action) openInto(key *age.X25519Identity, header []byte, volume *Volume) error {
	return withDeliveryValue(key, a.ciphertext, header, maxValue, func(raw []byte) error {
		if a.entry.compat && bytes.IndexByte(raw, 0) >= 0 {
			return ErrCompat
		}
		return volume.write(a.entry.key, raw)
	})
}

func withDeliveryValue(key *age.X25519Identity, sealed, header []byte, limit int, use func([]byte) error) error {
	reader, err := age.Decrypt(bytes.NewReader(sealed), key)
	if err != nil {
		return ErrDelivery
	}
	expected := append(binary.AppendUvarint(nil, uint64(len(header))), header...)
	body, err := io.ReadAll(io.LimitReader(reader, int64(len(expected)+limit+1)))
	defer clear(body)
	if err != nil || len(body) <= len(expected) || len(body) > len(expected)+limit || !bytes.Equal(body[:len(expected)], expected) {
		return ErrDelivery
	}
	return use(body[len(expected):])
}
