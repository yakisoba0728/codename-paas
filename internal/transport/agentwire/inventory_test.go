package agentwire

import (
	"bytes"
	"errors"
	"testing"
)

func TestInventoryInboxSerialLengthBoundaries(t *testing.T) {
	for _, length := range []int{0, 1, 20, 21, 256} {
		serial := bytes.Repeat([]byte{1}, length)
		report := []byte{2}
		frame, err := InventoryInboxFrame(serial, report)
		if length == 0 || length > 20 {
			if !errors.Is(err, ErrFrame) {
				t.Fatalf("serial length %d: err = %v, want ErrFrame", length, err)
			}
			continue
		}
		gotSerial, gotReport, inventory := ReadInventoryInboxFrame(frame)
		if err != nil || !inventory || !bytes.Equal(gotSerial, serial) || !bytes.Equal(gotReport, report) {
			t.Fatalf("serial length %d: frame = %x, err = %v", length, frame, err)
		}
	}
}
