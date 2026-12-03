package representation

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestVersionTracksRepresentationAndPropagatesEncodingErrors(t *testing.T) {
	first, err := Version(map[string]int{"a": 1, "b": 2})
	if err != nil || first == "" {
		t.Fatalf("representation version = %q, %v", first, err)
	}
	same, err := Version(map[string]int{"b": 2, "a": 1})
	if err != nil || same != first {
		t.Fatalf("same representation = %q, %v", same, err)
	}
	changed, err := Version(map[string]int{"a": 1, "b": 3})
	if err != nil || changed == "" || changed == first {
		t.Fatalf("changed representation = %q, %v", changed, err)
	}
	invalid, err := Version(make(chan int))
	var unsupported *json.UnsupportedTypeError
	if invalid != "" || !errors.As(err, &unsupported) {
		t.Fatalf("unsupported representation = %q, %v", invalid, err)
	}
}
