// Package pagination authenticates opaque cursor positions against the current query.
package pagination

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Binding struct {
	Key    work.Digest
	Domain string
	Scope  ports.TenantScope
	Filter work.ID
}

func (b Binding) tag(position []byte) []byte {
	mac := hmac.New(sha256.New, b.Key[:])
	_, _ = mac.Write([]byte(b.Domain))
	ref := b.Scope.Ref()
	for _, id := range []work.ID{ref.InstallationID, ref.OrganizationID, ref.ProjectID, ref.EnvironmentID,
		b.Filter, work.ID(b.Scope.Subject().ID())} {
		_, _ = mac.Write(id[:])
	}
	_, _ = mac.Write([]byte{byte(b.Scope.Subject().Kind())})
	_, _ = mac.Write(position)
	return mac.Sum(nil)
}

func (b Binding) Encode(position []byte) *string {
	return new(base64.RawURLEncoding.EncodeToString(append(position, b.tag(position)...)))
}

func (b Binding) Decode(token string, size int) ([]byte, bool) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(data) != size+sha256.Size || !hmac.Equal(data[size:], b.tag(data[:size])) {
		return nil, false
	}
	return data[:size], true
}
