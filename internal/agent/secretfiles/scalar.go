package secretfiles

import (
	"crypto/ecdh"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

// ScalarIdentity turns a raw X25519 private key, the form in which enrollment and
// return stage the node's sealing key (D-069), into the age identity and public key
// that NewNode and ParseConnectorKey read.
func ScalarIdentity(raw []byte) (secretvalue.Value, [32]byte, error) {
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return secretvalue.Value{}, [32]byte{}, ErrDelivery
	}
	encoded := ageIdentity(raw)
	defer clear(encoded)
	return secretvalue.New(encoded), [32]byte(private.PublicKey().Bytes()), nil
}

// ageIdentity writes the scalar in Bech32 (BIP 173) with the human-readable part
// "age-secret-key-", upper-cased as age writes identities.
func ageIdentity(data []byte) []byte {
	const hrp = "age-secret-key-"
	const alphabet = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
	groups := make([]byte, 0, (len(data)*8+4)/5+6)
	defer clear(groups[:cap(groups)])
	var acc uint32
	var bits uint
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			groups = append(groups, byte((acc>>bits)&31))
		}
	}
	if bits > 0 {
		groups = append(groups, byte((acc<<(5-bits))&31))
	}
	checksum := bech32Checksum(hrp, groups)
	for i := range 6 {
		groups = append(groups, byte((checksum>>(5*(5-i)))&31))
	}
	encoded := make([]byte, 0, len(hrp)+1+len(groups))
	for i := range len(hrp) {
		encoded = append(encoded, upper(hrp[i]))
	}
	encoded = append(encoded, '1')
	for _, group := range groups {
		encoded = append(encoded, alphabet[group])
	}
	return encoded
}

func bech32Checksum(hrp string, groups []byte) uint32 {
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	update := func(value byte) {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(value)
		for i, g := range generator {
			if top>>i&1 == 1 {
				checksum ^= g
			}
		}
	}
	for i := range len(hrp) {
		update(hrp[i] >> 5)
	}
	update(0)
	for i := range len(hrp) {
		update(hrp[i] & 31)
	}
	for _, group := range groups {
		update(group)
	}
	for range 6 {
		update(0)
	}
	return checksum ^ 1
}

func upper(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}
