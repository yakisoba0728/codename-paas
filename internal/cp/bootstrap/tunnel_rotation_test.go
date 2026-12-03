package bootstrap

import (
	"crypto/hmac"
	"crypto/sha256"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestTunnelRotationRetryOverwritesDerivedSecret(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	operation := ports.OperationID{42}
	first := rotationBytes(t)
	second := rotationBytes(t)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("codename/cloudflare-rotation/v1"))
	_, _ = h.Write(operation[:])
	derived := [32]byte(h.Sum(nil))
	if first == second || first == derived || second == derived {
		t.Fatal("rotation retry reused a secret recoverable from the old key file")
	}
}

func rotationBytes(t *testing.T) [32]byte {
	t.Helper()
	value := rotationSecret()
	defer value.Destroy()
	var result [32]byte
	if err := value.Reveal(func(raw []byte) error {
		copy(result[:], raw)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return result
}
