package plans

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCanonicalInputStableAndRejectsAmbiguity(t *testing.T) {
	canonical, err := canonicalObject([]byte(` {"nested": [{"z": -0, "a": 1e2}], "number": 9007199254740993, "fraction": 0.00100} `))
	if err != nil || string(canonical) != `{"fraction":0.001,"nested":[{"a":100,"z":0}],"number":9007199254740993}` {
		t.Fatalf("canonical object = %s, %v", canonical, err)
	}
	for _, raw := range []string{`[1]`, `{"x": 1, "x": 2}`, `{"x": 1e-500}`, `{}` + "\n{}"} {
		_, err := canonicalObject([]byte(raw))
		if !errors.Is(err, errcode.REQ006) {
			t.Fatalf("accepted invalid object %q: %v", raw, err)
		}
	}
	_, err = CanonicalInput(json.RawMessage(`{}`))
	if !errors.Is(err, errcode.REQ006) {
		t.Fatalf("accepted untyped top-level payload: %v", err)
	}
	_, err = CanonicalInput(make(chan int))
	if !errors.Is(err, errcode.REQ006) {
		t.Fatalf("accepted unencodable payload: %v", err)
	}
}

func TestOnlySingleStrongETagAndBoundedKey(t *testing.T) {
	digest := work.Digest{0xab}
	tag := ETag(digest)
	got, err := ParseIfMatch(tag)
	if err != nil || got != digest {
		t.Fatalf("valid tag %q was rejected: %v", tag, err)
	}
	for _, invalid := range []string{"*", "", "W/" + tag, tag + ", " + tag, ETag(work.Digest{})} {
		want := errcode.PLAN001
		if invalid == "" {
			want = errcode.PLAN006
		}
		_, err := ParseIfMatch(invalid)
		if !errors.Is(err, want) {
			t.Errorf("tag %q: %v", invalid, err)
		}
	}
	if _, err := keyDigest(work.Digest{1}, "valid-length???"); !errors.Is(err, errcode.REQ001) {
		t.Fatalf("invalid key accepted: %v", err)
	}
	first, err := keyDigest(work.Digest{1}, "valid-length-123456")
	if err != nil {
		t.Fatal(err)
	}
	other, err := keyDigest(work.Digest{2}, "valid-length-123456")
	if err != nil || first == other {
		t.Fatal("idempotency digest was not separated by key")
	}
}
