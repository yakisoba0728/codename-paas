package backup_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/platform/work"
)

var installation = work.ID{1, 2, 3}
var now = time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)

type memoryObjects map[string][]byte

func (m memoryObjects) Put(_ context.Context, key string, value []byte) error {
	m[key] = bytes.Clone(value)
	return nil
}

func (m memoryObjects) Get(_ context.Context, key string) ([]byte, error) {
	if data, ok := m[key]; ok {
		return bytes.Clone(data), nil
	}
	return nil, backup.ErrObjectMissing
}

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
