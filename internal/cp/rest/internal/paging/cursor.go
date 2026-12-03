package paging

import (
	"encoding/binary"
	"time"

	"github.com/codename-dev/codename/internal/cp/rest/pagination"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// Binding limits a cursor to one endpoint, scope, and principal.
type Binding struct {
	Key    work.Digest
	Domain string
	Action model.Action
	Scope  ports.TenantScope
	Target work.ID
}

const cursorSize = 8 + 8 + len(work.ID{})

func (b Binding) tokenBinding() pagination.Binding {
	return pagination.Binding{Key: b.Key, Domain: b.Domain + string(b.Action), Scope: b.Scope, Filter: b.Target}
}

func (b Binding) Encode(asOf, created time.Time, id work.ID) *string {
	data := make([]byte, 0, cursorSize)
	data, _ = binary.Append(data, binary.BigEndian, [2]int64{asOf.UnixMicro(), created.UnixMicro()})
	data = append(data, id[:]...)
	return b.tokenBinding().Encode(data)
}

func (b Binding) Decode(now time.Time, token string) (asOf, before time.Time, id work.ID, err error) {
	payload, ok := b.tokenBinding().Decode(token, cursorSize)
	if !ok {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	var micros [2]int64
	if _, err := binary.Decode(payload, binary.BigEndian, &micros); err != nil {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	asOf = time.UnixMicro(micros[0]).UTC()
	before = time.UnixMicro(micros[1]).UTC()
	id = work.ID(payload[16 : 16+len(work.ID{})])
	if asOf.After(now) || now.Sub(asOf) >= 15*time.Minute || before.After(asOf) || id == (work.ID{}) {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	return asOf, before, id, nil
}
