package pki_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/codename-dev/codename/internal/workcodec"
)

func fixedCSRFixture(t *testing.T) *registryFixture {
	t.Helper()
	f := newRegistryFixture(t)
	seed := [32]byte{}
	for i := range seed {
		seed[i] = byte(i)
	}
	f.identity = ed25519.NewKeyFromSeed(seed[:])
	f.input.CSR = newCSR(t, f.identity)
	f.approval.CSRDigest = sha256.Sum256(f.input.CSR)

	csr, err := x509.ParseCertificateRequest(f.input.CSR)
	requireNoError(t, err)
	input := sha256.Sum256(csr.RawTBSCertificateRequest)
	assertLifecycleHex(t, "PKCS#10 signing input SHA-256", input[:], "0b1202a96ad2727c9ce3f880df50ce8a7fadf63f84302efce7f25eb8dcda6a01")
	assertLifecycleHex(t, "PKCS#10 Ed25519 signature", csr.Signature, "fe4fa2c3fed0b7760b354290cac78914c58404ef165ef5a067414719c36c737a85a0171fe90ffc4700c6071380824cd870cf619d82fcec4a541697c2b032ba08")
	return f
}

// Replace the issued random challenge in the transaction double so the return proof has stable bytes.
func fixedReturnChallenge(t *testing.T, f *registryFixture, issued workcodec.SealChallenge) workcodec.SealChallenge {
	t.Helper()
	oldID := issued.ID
	issued.ID = identifier(42)
	for i := range issued.Nonce {
		issued.Nonce[i] = byte(i + 64)
	}
	row := f.store.state.challenges[oldID]
	delete(f.store.state.challenges, oldID)
	row.ID, row.Nonce = issued.ID, issued.Nonce
	f.store.state.challenges[issued.ID] = row

	challengeKey := [32]byte{2}
	mac := hmac.New(sha256.New, challengeKey[:])
	_, _ = mac.Write(issued.ID[:])
	_, _ = mac.Write(issued.Nonce[:])
	x25519, err := ecdh.X25519().NewPrivateKey(mac.Sum(nil))
	requireNoError(t, err)
	issued.EphemeralPublicKey = [32]byte(x25519.PublicKey().Bytes())
	return issued
}

func fixedReturnKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 32)
	}
	key, err := ecdh.X25519().NewPrivateKey(seed[:])
	requireNoError(t, err)
	return key
}

func assertLifecycleHex(t *testing.T, name string, got []byte, expected string) {
	t.Helper()
	if actual := hex.EncodeToString(got); actual != expected {
		t.Errorf("%s: got %s, want %s", name, actual, expected)
	}
}
