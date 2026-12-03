package paging

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"time"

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

const cursorSize = 8 + 8 + len(work.ID{}) + sha256.Size

func (b Binding) sign(data []byte) []byte {
	mac := hmac.New(sha256.New, b.Key[:])
	_, _ = mac.Write([]byte(b.Domain + string(b.Action)))
	ref := b.Scope.Ref()
	for _, id := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		b.Target, work.ID(b.Scope.Subject().ID())} {
		_, _ = mac.Write(id[:])
	}
	_, _ = mac.Write([]byte{byte(b.Scope.Subject().Kind())})
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func (b Binding) Encode(asOf, created time.Time, id work.ID) *string {
	data := make([]byte, 0, cursorSize)
	data, _ = binary.Append(data, binary.BigEndian, [2]int64{asOf.UnixMicro(), created.UnixMicro()})
	data = append(data, id[:]...)
	data = append(data, b.sign(data)...)
	return new(base64.RawURLEncoding.EncodeToString(data))
}

func (b Binding) Decode(now time.Time, token string) (asOf, before time.Time, id work.ID, err error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) != cursorSize {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	payload, signature := data[:cursorSize-sha256.Size], data[cursorSize-sha256.Size:]
	if !hmac.Equal(signature, b.sign(payload)) {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	var micros [2]int64
	if _, err := binary.Decode(payload, binary.BigEndian, &micros); err != nil {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	asOf = time.UnixMicro(micros[0]).UTC()
	before = time.UnixMicro(micros[1]).UTC()
	id = work.ID(data[16 : 16+len(work.ID{})])
	if asOf.After(now) || now.Sub(asOf) >= 15*time.Minute || before.After(asOf) || id == (work.ID{}) {
		return time.Time{}, time.Time{}, work.ID{}, errcode.REQ001
	}
	return asOf, before, id, nil
}
