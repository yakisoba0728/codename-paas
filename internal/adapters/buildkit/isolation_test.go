package buildkit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

func TestIsolationHoldSurvivesRestartUntilIndependentCheck(t *testing.T) {
	failed := &argvFixture{failAt: "filter read"}
	old, request := testBuild(t, failed)
	if _, err := old.Build(t.Context(), request); !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("필터 확인 실패로 빌드가 보류되지 않음: %v", err)
	}
	if _, err := os.Stat(filepath.Join(old.artifactDir, isolationMarker)); err != nil {
		t.Fatalf("보류 기록이 저장되지 않음: %v", err)
	}
	restarted, err := New(Config{DockerPath: testDocker, SocketPath: "/var/run/docker.sock", ArtifactDir: old.artifactDir, Egress: old.egress})
	if err != nil {
		t.Fatal(err)
	}
	probe := &argvFixture{t: t, failAt: "filter read"}
	restarted.docker = probe
	if _, err := restarted.Build(t.Context(), request); !errors.Is(err, ErrIsolationHeld) || len(probe.commands) != 0 {
		t.Fatalf("재시작 뒤 보류된 빌드가 실행됨: %v, %v", err, probe.commands)
	}
	restarted.inspectIdle(t.Context(), false)
	if err := restarted.admitBuild(); !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("실패한 재검증으로 보류가 해제됨: %v", err)
	}
	probe.failAt = ""
	restarted.inspectIdle(t.Context(), true)
	if _, err := os.Stat(filepath.Join(old.artifactDir, isolationMarker)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("독립 재검증 뒤 보류 기록이 남음: %v", err)
	}
	artifact, err := restarted.Build(t.Context(), request)
	if err != nil || artifact.Path == "" {
		t.Fatalf("독립 재검증 성공 뒤 빌드가 재개되지 않음: %v", err)
	}
}

func TestIsolationReloadCancelsRunningExport(t *testing.T) {
	fixture := new(argvFixture)
	builder, _ := testBuild(t, fixture)
	run := &isolationExport{started: make(chan struct{}), stopped: make(chan struct{})}
	builder.docker = run
	session := buildSession{builder: builder, stage: builder.artifactDir, name: builder.prefix + "0123456789abcd"}
	result := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	go func() {
		result <- session.export(ctx, networkFilters{anchor: "expected"}, []string{"exec", session.name, "buildctl", "build"})
	}()
	select {
	case <-run.started:
	case <-ctx.Done():
		t.Fatal("빌드 내보내기가 시작되지 않음")
	}

	reloads := make(chan struct{}, 1)
	reloads <- struct{}{}
	monitorCtx, stop := context.WithCancel(ctx)
	defer stop()
	builder.slot <- struct{}{}
	defer func() { <-builder.slot }()
	monitored := make(chan error, 1)
	go func() { monitored <- builder.RunIsolationChecks(monitorCtx, reloads) }()
	select {
	case err := <-result:
		if !errors.Is(err, ErrIsolationHeld) {
			t.Fatalf("재적재 뒤 필터 유실이 보류로 분류되지 않음: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("재적재 뒤 진행 중인 빌드가 취소되지 않음")
	}
	select {
	case <-run.stopped:
	default:
		t.Fatal("외부 내보내기 명령이 계속 실행됨")
	}
	stop()
	if err := <-monitored; err != nil {
		t.Fatal(err)
	}
}

type isolationExport struct {
	started, stopped chan struct{}
}

func (f *isolationExport) Run(ctx context.Context, _ []byte, args ...string) (execargv.Result, error) {
	switch commandName(args) {
	case "export":
		close(f.started)
		<-ctx.Done()
		close(f.stopped)
		return execargv.Result{}, ctx.Err()
	case "wait":
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	default:
		return execargv.Result{}, errFake
	}
}

func TestIsolationMonitorChecksWhileIdle(t *testing.T) {
	b, _ := testBuild(t, new(argvFixture))
	checked := make(chan struct{}, 1)
	b.docker = isolationIdleProbe{checked: checked}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	events := make(chan struct{})
	go func() { done <- b.monitorIsolation(ctx, events, 10*time.Millisecond) }()
	select {
	case <-checked:
	case <-ctx.Done():
		t.Fatal("유휴 상태에서 두 필터 재검증이 시작되지 않음")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := b.admitBuild(); !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("실패한 유휴 점검이 새 빌드를 막지 못함: %v", err)
	}
}

type isolationIdleProbe struct {
	checked chan<- struct{}
}

func (f isolationIdleProbe) Run(context.Context, []byte, ...string) (execargv.Result, error) {
	select {
	case f.checked <- struct{}{}:
	default:
	}
	return execargv.Result{}, errFake
}
