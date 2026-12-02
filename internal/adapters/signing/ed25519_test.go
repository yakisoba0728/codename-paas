package signing

import "testing"

func TestEd25519RejectsInvalidKeyAndTampering(t *testing.T) {
	if _, err := NewEd25519([]byte{1}); err == nil {
		t.Fatal("invalid seed length accepted")
	}
	if _, err := NewEd25519(make([]byte, 32)); err == nil {
		t.Fatal("unconfigured seed accepted")
	}
	seed := [32]byte{1}
	key, err := NewEd25519(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	clear(seed[:])
	input := []byte("canonical preimage fixture")
	sig, err := key.Sign(input)
	if err != nil || !Verify(key.PublicKey(), input, sig) {
		t.Fatalf("signature did not verify: %v", err)
	}
	input[0] ^= 1
	if Verify(key.PublicKey(), input, sig) || Verify([32]byte{}, input, sig) {
		t.Fatal("invalid signature accepted")
	}
}
