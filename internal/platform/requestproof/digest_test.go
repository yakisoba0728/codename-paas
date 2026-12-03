package requestproof

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestDigestCanonicalizesPublicRequest(t *testing.T) {
	want := sha256.Sum256([]byte(`{"kind":"pat","ttlSeconds":3600}`))
	got, err := Digest([]byte(`{ "ttlSeconds": 3.6e3, "kind": "pat" }`))
	if err != nil || got != want {
		t.Fatalf("digest %x, error %v", got, err)
	}
	if _, err := Digest([]byte(`{"kind":"pat","kind":"ai"}`)); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("duplicate object member: %v", err)
	}
}
