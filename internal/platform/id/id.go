package id

import (
	"crypto/rand"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

type IDSource interface {
	New() (work.ID, error)
}

// Random generates RFC 9562 version 4 identifiers.
type Random struct{}

func (Random) New() (work.ID, error) {
	var id work.ID
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return id, nil
}

var _ IDSource = Random{}

// Next treats a zero identifier as a source failure, because the zero ID means "unset" everywhere else.
func Next(source IDSource) (work.ID, error) {
	value, err := source.New()
	if err != nil || value == (work.ID{}) {
		return work.ID{}, errcode.New(errcode.PLATFORM001, err)
	}
	return value, nil
}
