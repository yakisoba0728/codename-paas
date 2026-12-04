package pki_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/signing"
)

func TestEd25519AdapterMatchesContractVectors(t *testing.T) {
	fixture, err := os.ReadFile("../../contract/testdata/agent-preimages.json")
	requireNoError(t, err)
	var vectors map[string]struct {
		Input     string `json:"signing_input_hex"`
		Signature string `json:"ed25519"`
	}
	requireNoError(t, json.Unmarshal(fixture, &vectors))
	var seed [32]byte
	for index := range seed {
		seed[index] = byte(index)
	}
	key, err := signing.NewEd25519(seed[:])
	requireNoError(t, err)
	checked := 0
	for name, vector := range vectors {
		if vector.Signature == "" {
			continue
		}
		checked++
		t.Run(name, func(t *testing.T) {
			body, err := hex.DecodeString(vector.Input)
			requireNoError(t, err)
			expected, err := hex.DecodeString(vector.Signature)
			requireNoError(t, err)
			actual, err := key.Sign(body)
			requireNoError(t, err)
			if !bytes.Equal(expected, actual) || !signing.Verify(key.PublicKey(), body, expected) {
				t.Fatal("signature differs from contract")
			}
		})
	}
	if len(vectors) != 34 || checked != 25 {
		t.Fatalf("found %d vectors and %d signatures", len(vectors), checked)
	}
}
