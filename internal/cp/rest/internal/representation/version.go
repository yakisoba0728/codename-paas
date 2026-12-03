package representation

import (
	"crypto/sha256"
	"encoding/json"

	"github.com/codename-dev/codename/internal/platform/work"
)

func Version(body any) (string, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return work.Digest(sha256.Sum256(data)).String(), nil
}
