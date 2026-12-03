package observability

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"
)

func TestCursorSignedTimesAndFullPosition(t *testing.T) {
	box, err := newCursorCipher([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	beforeEpoch := time.Unix(-2, 123).UTC()
	want := cursorState{position: math.MaxUint64, anchor: beforeEpoch, expires: time.Unix(-1, 0).UTC()}
	binding := []byte("request")
	token := encodeCursor(box, binding, want)
	got, err := decodeCursor(box, binding, token)
	if err != nil || got != want {
		t.Fatalf("decoded = %+v, want %+v, error = %v", got, want, err)
	}
}

func TestCursorTimeEncodingRejectsMalformedValues(t *testing.T) {
	for _, values := range [][]byte{
		{0xff},
		{0, 1, 0},
		{0, 0, 0, 0},
	} {
		data := append(binary.BigEndian.AppendUint64(nil, 1), values...)
		if _, err := parseCursor(data); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("accepted time encoding %x: %v", values, err)
		}
	}
}
