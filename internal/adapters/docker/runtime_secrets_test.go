package docker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/moby/moby/api/types/volume"
)

func TestRetireRetriesOwnedSecretWrapperAfterContainerRemoval(t *testing.T) {
	in := testPlacement()
	in.Docker.Operation = runtime.DockerRetire
	path := "/volumes/" + secretWrapperName(in)
	owned := get(path, encode(volume.Volume{Name: secretWrapperName(in), Driver: "local", Scope: "local", Labels: secretWrapperLabels(in)}))
	running := inspectFixture(in, "current", "running", containerLabels(in))
	e := fakeExecutor(t, containerList(in, "current"), running,
		mutate("POST", "/containers/current/stop", ""), inspectFixture(in, "current", "exited", containerLabels(in)),
		mutate("DELETE", "/containers/current", ""), owned, exchange{method: "DELETE", path: path, status: 500},
		get("/containers/json", "[]"), owned, mutate("DELETE", path, ""), get("/networks", "[]"))
	if err := e.retire(t.Context(), in); !errors.Is(err, errcode.WORK002) {
		t.Fatalf("볼륨 삭제 실패가 전달되지 않았습니다: %v", err)
	}
	if err := e.retire(t.Context(), in); err != nil {
		t.Fatalf("컨테이너 삭제 이후 래퍼 볼륨을 정리하지 못했습니다: %v", err)
	}
}

func TestRetireKeepsSecretWrapperWithoutMatchingOwner(t *testing.T) {
	in := testPlacement()
	path := "/volumes/" + secretWrapperName(in)
	foreign := get(path, encode(volume.Volume{Name: secretWrapperName(in), Driver: "local", Scope: "local", Labels: map[string]string{secretWrapperLabel: "true"}}))
	e := fakeExecutor(t, get("/containers/json", "[]"), foreign)
	if err := e.retire(t.Context(), in); !errors.Is(err, errcode.RES002) {
		t.Fatalf("소유권이 없는 볼륨의 정리를 거부하지 않았습니다: %v", err)
	}
}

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
