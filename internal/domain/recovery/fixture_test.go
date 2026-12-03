package recovery_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
)

var installation = work.ID{1, 2, 3}
var now = time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newSigningKey(t *testing.T) (ed25519.PublicKey, func([]byte) ([]byte, error)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	must(t, err)
	return pub, func(msg []byte) ([]byte, error) { return ed25519.Sign(priv, msg), nil }
}
