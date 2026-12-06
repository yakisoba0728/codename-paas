package docker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestWriteSecretFrameEnforcesPayloadSize(t *testing.T) {
	var wire bytes.Buffer
	for _, size := range []int{0, work.MaxRuntimeSecretSize + 1} {
		if err := writeSecretFrame(&wire, make([]byte, size)); !errors.Is(err, errcode.RUN002) || wire.Len() != 0 {
			t.Fatalf("허용 범위 밖 크기 %d: 기록된 길이 %d, 오류 %v", size, wire.Len(), err)
		}
	}
	payload := bytes.Repeat([]byte{0xa5}, work.MaxRuntimeSecretSize)
	if err := writeSecretFrame(&wire, payload); err != nil {
		t.Fatal(err)
	}
	frame := wire.Bytes()
	if len(frame) != 4+len(payload) || binary.BigEndian.Uint32(frame[:4]) != work.MaxRuntimeSecretSize ||
		!bytes.Equal(frame[4:], payload) {
		t.Fatal("상한 크기의 시크릿 프레임에 올바른 길이와 페이로드가 기록되지 않았습니다")
	}
}
