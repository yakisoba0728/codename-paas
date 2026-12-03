package secretfiles

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

// TestScalarIdentityMatchesTheAgeEncoding keeps the sealing key that a return stages usable
// for sealed deliveries: the encoded scalar is the age identity of the same X25519 key.
func TestScalarIdentityMatchesTheAgeEncoding(t *testing.T) {
	// The provisioned fixture key of the builder and connector tests is the scalar 0x00..0x1f.
	fixture := make([]byte, 32)
	for i := range fixture {
		fixture[i] = byte(i)
	}
	value, public, err := ScalarIdentity(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var encoded []byte
	if err := value.Reveal(func(raw []byte) error { encoded = bytes.Clone(raw); return nil }); err != nil {
		t.Fatal(err)
	}
	if string(encoded) != "AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG" ||
		hex.EncodeToString(public[:]) != "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f" {
		t.Fatalf("fixture scalar encoded as %s with public key %x", encoded, public)
	}
	for range 8 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		value, public, err := ScalarIdentity(key.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		// NewNode accepts the identity only when its age recipient is the X25519 public key.
		if _, err := NewNode(Identity{InstallationID: [16]byte{1}, OrganizationID: [16]byte{2}, AgentID: [16]byte{3}, EnrollmentGeneration: 2},
			public, value); err != nil || public != [32]byte(key.PublicKey().Bytes()) {
			t.Fatalf("the encoded scalar is not the age identity of its key: %v", err)
		}
	}
	if _, _, err := ScalarIdentity(fixture[:31]); !errors.Is(err, ErrDelivery) {
		t.Fatalf("a short scalar was encoded: %v", err)
	}
}

// TestReturnedScalarOpensWhatTheCPSealsToItsRegisteredKey opens a tunnel token that the CP seals,
// as it does after a return, to the X25519 key that the return registered (D-069).
func TestReturnedScalarOpensWhatTheCPSealsToItsRegisteredKey(t *testing.T) {
	scalar, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registered := scalar.PublicKey()
	//lint:ignore SA1019 D-069 uses the registered X25519 wire key.
	//nolint:staticcheck // D-069 uses the registered X25519 wire key.
	encoded, err := plugin.EncodeX25519Recipient(registered)
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1019 D-069 uses the registered X25519 wire key.
	//nolint:staticcheck // D-069 uses the registered X25519 wire key.
	recipient, err := age.ParseX25519Recipient(encoded)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte("tunnel token binding")
	var sealed bytes.Buffer
	writer, err := age.Encrypt(&sealed, recipient)
	if err != nil {
		t.Fatal(err)
	}
	_, err = writer.Write(append(append(binary.AppendUvarint(nil, uint64(len(header))), header...), "token"...))
	if err := errors.Join(err, writer.Close()); err != nil {
		t.Fatal(err)
	}
	identity, public, err := ScalarIdentity(scalar.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Destroy()
	var key ConnectorKey
	if err := identity.Reveal(func(raw []byte) error {
		var parseErr error
		key, parseErr = ParseConnectorKey(public, raw)
		return parseErr
	}); err != nil {
		t.Fatal(err)
	}
	var opened string
	if err := key.WithToken(sealed.Bytes(), sha256.Sum256(registered.Bytes()), header, func(token secretvalue.Value) error {
		return token.Reveal(func(raw []byte) error { opened = string(raw); return nil })
	}); err != nil || opened != "token" {
		t.Fatalf("the returned key did not open the token sealed to its registered key: %v", err)
	}
}
