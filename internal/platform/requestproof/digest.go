package requestproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// Digest binds an action to its RFC 8785 canonical JSON object.
func Digest(body []byte) (work.Digest, error) {
	canonical := jsontext.Value(bytes.Clone(bytes.TrimSpace(body)))
	if len(canonical) == 0 || canonical[0] != '{' || canonical.Canonicalize() != nil {
		return work.Digest{}, errcode.REQ006
	}
	return sha256.Sum256(canonical), nil
}

// ApplyDigest binds the reviewed plan digest and the optional approval reference.
func ApplyDigest(planDigest, approvalRef string) (work.Digest, error) {
	body, err := json.Marshal(struct {
		PlanDigest  string `json:"planDigest"`
		ApprovalRef string `json:"approvalRef,omitempty"`
	}{planDigest, approvalRef})
	if err != nil {
		return work.Digest{}, err
	}
	return Digest(body)
}
