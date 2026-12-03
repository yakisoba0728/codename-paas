package work

import (
	"encoding/json"
	"testing"
)

func TestCanonicalID(t *testing.T) {
	const expected = "12345678-0123-4abc-8def-123456789abc"
	id, err := ParseID(expected)
	if err != nil || id.String() != expected {
		t.Fatalf("ID round trip returned %v: %v", id, err)
	}
	data, err := json.Marshal(id)
	if err != nil || string(data) != `"`+expected+`"` {
		t.Fatalf("encoded %s: %v", data, err)
	}
	for _, text := range []string{"12345678-0123-4ABC-8def-123456789abc", "1234567801234abc8def123456789abc", "12345678-0123-4abc-8def-123456789abg"} {
		if err := id.UnmarshalText([]byte(text)); err == nil || id.String() != expected {
			t.Fatalf("accepted invalid ID %q or replaced existing ID", text)
		}
	}
}

func BenchmarkParseID(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseID("12345678-0123-4abc-8def-123456789abc"); err != nil {
			b.Fatal(err)
		}
	}
}
