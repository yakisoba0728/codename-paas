package id

import (
	"crypto/rand"

	"github.com/codename-dev/codename/internal/platform/work"
)

// Random generates RFC 9562 version 4 identifiers and satisfies ports.IDSource.
type Random struct{}

func (Random) New() (work.ID, error) {
	var id work.ID
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id, nil
}
