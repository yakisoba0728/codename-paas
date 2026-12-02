package id

import (
	"crypto/rand"
	"encoding/hex"
)

// IDSource supplies canonical UUID strings for callers to convert to their domain ID.
type IDSource interface {
	New() (string, error)
}

// Random generates RFC UUID version 4 identifiers.
type Random struct{}

func (Random) New() (string, error) {
	var raw [16]byte
	rand.Read(raw[:])
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	var result [36]byte
	hex.Encode(result[:8], raw[:4])
	result[8] = '-'
	hex.Encode(result[9:13], raw[4:6])
	result[13] = '-'
	hex.Encode(result[14:18], raw[6:8])
	result[18] = '-'
	hex.Encode(result[19:23], raw[8:10])
	result[23] = '-'
	hex.Encode(result[24:], raw[10:])
	return string(result[:]), nil
}
