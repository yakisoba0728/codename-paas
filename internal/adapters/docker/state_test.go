package docker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestFenceSurvivesRetirement(t *testing.T) {
	in := testPlacement()
	e := fakeExecutor(t)
	root, lock, err := e.lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	if err := e.recordFence(root, in); err != nil {
		t.Fatal(err)
	}
	if err := e.recordFence(root, in); err != nil {
		t.Fatal(err)
	}
	in.Docker.Operation = runtime.DockerRetire
	if err := e.recordFence(root, in); err != nil {
		t.Fatal(err)
	}
	if err := e.recordFence(root, in); err != nil {
		t.Fatal(err)
	}
	in.Docker.Operation = runtime.DockerEnsure
	if err := e.recordFence(root, in); errcode.Of(err) != errcode.AGENT003 {
		t.Fatalf("같은 세대의 은퇴한 리비전 수락: %v", err)
	}
	in.Resource.Generation++
	in.Resource.Fence++
	if err := e.recordFence(root, in); err != nil {
		t.Fatal(err)
	}
	in.Resource.Fence--
	if err := e.recordFence(root, in); errcode.Of(err) != errcode.AGENT003 {
		t.Fatalf("낮은 펜스 수락: %v", err)
	}
	in.Docker.OrganizationID = work.ID{98}
	if err := e.recordFence(root, in); errcode.Of(err) != errcode.RES002 {
		t.Fatalf("다른 소유자의 펜스 수락: %v", err)
	}
	if err := root.WriteFile(e.fencePath(in.Resource.ID), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.recordFence(root, in); errcode.Of(err) != errcode.WORK002 {
		t.Fatalf("손상된 원장이 있는 상태에서 진행: %v", err)
	}
}

func TestFenceRejectsRelativeLink(t *testing.T) {
	e := fakeExecutor(t)
	root, lock, err := e.lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	in := testPlacement()
	if err := writeFence(root, "other", resourceFence{Resource: in.Resource}); err != nil {
		t.Fatal(err)
	}
	name := e.fencePath(in.Resource.ID)
	if err := root.Symlink("other", name); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readFence(root, in.Resource.ID); errcode.Of(err) != errcode.WORK002 {
		t.Fatalf("fence relative link returned %v", err)
	}
}

func TestEngineLockHonorsContext(t *testing.T) {
	e := fakeExecutor(t)
	root, lock, err := e.lock(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close(); _ = lock.Close() }()
	second := fakeExecutor(t)
	second.stateDir = e.stateDir
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	if _, _, err := second.lock(ctx); errcode.Of(err) != errcode.WORK002 {
		t.Fatalf("잠금 대기 중 취소 분류: %v", err)
	}
	second.stateDir = filepath.Join(t.TempDir(), "unsafe")
	if err := os.Mkdir(second.stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := second.lock(t.Context()); errcode.Of(err) != errcode.RUN002 {
		t.Fatalf("공유 쓰기 경계를 벗어난 원장 수락: %v", err)
	}
}
