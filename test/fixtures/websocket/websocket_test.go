package websocket

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestWriteTextUsesBoundedFrameLengths(t *testing.T) {
	for _, tc := range []struct {
		size   int
		header []byte
	}{
		{125, []byte{0x81, 125}},
		{126, []byte{0x81, 126, 0, 126}},
		{maxText, []byte{0x81, 126, 4, 0}},
	} {
		var wire bytes.Buffer
		if err := WriteText(&wire, strings.Repeat("a", tc.size), false); err != nil {
			t.Fatalf("크기 %d의 텍스트 프레임: %v", tc.size, err)
		}
		if wire.Len() != len(tc.header)+tc.size || !bytes.HasPrefix(wire.Bytes(), tc.header) {
			t.Fatalf("크기 %d의 프레임 길이 인코딩이 올바르지 않습니다", tc.size)
		}
	}
	var wire bytes.Buffer
	if err := WriteText(&wire, strings.Repeat("a", maxText+1), false); !errors.Is(err, errFrame) || wire.Len() != 0 {
		t.Fatal("상한을 넘은 텍스트 프레임이 기록됐습니다")
	}
}
