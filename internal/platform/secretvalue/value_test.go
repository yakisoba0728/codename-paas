package secretvalue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactedAndNotSerializable(t *testing.T) {
	canary := []byte("fixture-sensitive-value")
	value := New(canary)
	for _, format := range []string{"%v", "%+v", "%#v", "%q", "%x", "%s", "%p"} {
		text := fmt.Sprintf(format, &value)
		if strings.Contains(text, string(canary)) {
			t.Fatalf("%s leaked the value", format)
		}
		if format != "%p" && text != redacted {
			t.Fatalf("%s returned %q", format, text)
		}
	}
	if encoded, err := json.Marshal(struct{ Value Value }{value}); !errors.Is(err, ErrSerialization) || len(encoded) != 0 {
		t.Fatalf("JSON accepted the value: %v", err)
	}
	if encoded, err := value.MarshalYAML(); !errors.Is(err, ErrSerialization) || encoded != nil {
		t.Fatalf("YAML accepted the value: %v", err)
	}
	var output bytes.Buffer
	slog.New(slog.NewJSONHandler(&output, nil)).InfoContext(t.Context(), "fixture", "value", value)
	if !strings.Contains(output.String(), redacted) || strings.Contains(output.String(), string(canary)) {
		t.Fatal("log failed to redact the secret")
	}
}

func TestRevealZeroizesAndDestroyInvalidatesCopies(t *testing.T) {
	original := []byte("fixture-sensitive-value")
	value := New(original)
	clear(original)
	valueCopy := value
	var borrowed []byte
	useErr := errors.New("fixture callback error")
	err := value.Reveal(func(data []byte) error {
		borrowed = data
		if string(data) != "fixture-sensitive-value" {
			t.Fatal("original mutation affected owned secret")
		}
		return useErr
	})
	if !errors.Is(err, useErr) || !bytes.Equal(borrowed, make([]byte, len(borrowed))) {
		t.Fatal("revealed bytes survived use")
	}
	valueCopy.Destroy()
	if err := value.Reveal(func([]byte) error { t.Fatal("destroyed value was revealed"); return nil }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
}
