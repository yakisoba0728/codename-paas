package buildkit

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

func TestManagedBuilderRequiresStartupVerification(t *testing.T) {
	fixture := new(argvFixture)
	builder, request := testBuild(t, fixture)
	builder.managed = true
	builder.diskCheck = func(string, uint64) error { return nil }
	if _, err := builder.Build(t.Context(), request); !errors.Is(err, ErrIsolationHeld) || len(fixture.commands) != 0 {
		t.Fatalf("기동 검증 전 빌드가 Docker에 도달함: %v, %v", err, fixture.commands)
	}
	builder.docker = startupFixture{fixture}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- builder.RunIsolationChecks(ctx, make(chan struct{})) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	awaitReady(t, builder)
}

type startupFixture struct{ *argvFixture }

func (f startupFixture) Run(ctx context.Context, stdin []byte, args ...string) (execargv.Result, error) {
	if slices.Contains(args, "label=codename.build") || slices.Contains(args, "--entrypoint=/usr/sbin/iptables") && args[4] == "run" {
		return execargv.Result{}, nil
	}
	return f.argvFixture.Run(ctx, stdin, args...)
}

func awaitReady(t *testing.T, b *Builder) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-timer.C:
			t.Fatal("독립 검사를 통과한 빌더가 준비되지 않음")
		case <-tick.C:
			if b.CheckAdmission(t.Context()) == nil {
				return
			}
		}
	}
}

func TestManagedBuilderRejectsDiskShortageWithoutIsolationHold(t *testing.T) {
	fixture := new(argvFixture)
	builder, request := testBuild(t, fixture)
	builder.managed = true
	builder.isolation.monitor.Store(true)
	builder.isolation.ready.Store(true)
	builder.diskCheck = func(path string, budget uint64) error {
		if path != builder.artifactDir || budget != maxArchive+2_048_000_000 {
			t.Fatalf("디스크 검사 입력: %q, %d", path, budget)
		}
		return ErrDiskUnavailable
	}
	_, err := builder.Build(t.Context(), request)
	if !errors.Is(err, ErrDiskUnavailable) || errors.Is(err, ErrIsolationHeld) || len(fixture.commands) != 0 {
		t.Fatalf("디스크 부족이 기동 전 거부로 처리되지 않음: %v, %v", err, fixture.commands)
	}
	builder.diskCheck = func(string, uint64) error { return nil }
	if err := builder.CheckAdmission(t.Context()); err != nil {
		t.Fatalf("여유 공간을 복구한 뒤 디스크 보류가 남음: %v", err)
	}
	if availableDisk(2, 4096, 8193) || !availableDisk(2, 4096, 8192) ||
		!availableDisk(math.MaxUint64, 4096, math.MaxUint64) || availableDisk(2, -1, 1) {
		t.Fatal("여유 공간의 경계값 판정 오류")
	}
}

func TestManagedReloadRechecksWithoutCancelAndDisconnectCancels(t *testing.T) {
	builder, _ := testBuild(t, new(argvFixture))
	builder.managed = true
	builder.slot <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	fixture := &reloadFixture{started: make(chan struct{}), checked: make(chan struct{}),
		anchor: "-P OUTPUT DROP\n-A OUTPUT -j ACCEPT\n", host: "-N fixture\n"}
	builder.docker = fixture
	session := buildSession{builder: builder, stage: builder.artifactDir, name: builder.prefix + "abcdefgh"}
	built := make(chan error, 1)
	go func() {
		defer func() { <-builder.slot }()
		built <- session.export(ctx, networkFilters{anchor: fixture.anchor, host: strings.ReplaceAll(fixture.host, "fixture", session.bridge())},
			[]string{"exec", session.name, "buildctl", "build"})
	}()
	awaitSignal(t, ctx, fixture.started, "빌드 시작")
	events, disconnect := make(chan struct{}, 1), make(chan struct{})
	monitorDone := make(chan error, 1)
	go func() {
		monitorDone <- builder.runSubscriptions(ctx, []watchReloads{func(ctx context.Context, notify func()) error {
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-events:
					notify()
				case <-disconnect:
					return errors.New("fixture stream disconnected")
				}
			}
		}})
	}()
	events <- struct{}{}
	awaitSignal(t, ctx, fixture.checked, "정상 재검증")
	select {
	case err := <-built:
		t.Fatalf("정상 규칙을 확인한 빌드가 취소됨: %v", err)
	default:
	}
	close(disconnect)
	select {
	case err := <-built:
		if !errors.Is(err, ErrIsolationHeld) {
			t.Fatalf("구독 유실이 진행 중 빌드를 보류하지 않음: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("구독 유실 뒤 빌드가 계속 실행됨")
	}
	select {
	case err := <-monitorDone:
		if err == nil {
			t.Fatal("구독 유실이 감독 루프에 전달되지 않음")
		}
	case <-ctx.Done():
		t.Fatal("구독 유실 뒤 점검 루프가 종료되지 않음")
	}
	if err := builder.CheckAdmission(t.Context()); !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("재검증 전에 새 빌드를 허용함: %v", err)
	}
}

func awaitSignal(t *testing.T, ctx context.Context, ready <-chan struct{}, phase string) {
	t.Helper()
	select {
	case <-ctx.Done():
		t.Fatalf("%s 시간 초과", phase)
	case <-ready:
	}
}

type reloadFixture struct {
	started, checked, anchorStopped chan struct{}
	anchor, host                    string
	sent                            sync.Once
}

func (f *reloadFixture) Run(ctx context.Context, _ []byte, args ...string) (execargv.Result, error) {
	switch commandName(args) {
	case "export":
		close(f.started)
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	case "wait":
		select {
		case <-f.anchorStopped:
			return execargv.Result{}, nil
		case <-ctx.Done():
			return execargv.Result{}, ctx.Err()
		}
	case "filter read":
		// Docker output is trimmed by command(). Include an actual output rule.
		return execargv.Result{Stdout: []byte(f.anchor)}, nil
	case "run":
		bridge := args[len(args)-1]
		f.sent.Do(func() { close(f.checked) })
		rows := "-A INPUT -i " + bridge + " -j REJECT\n-A FORWARD -i " + bridge + " -j " + bridge +
			"\n-A DOCKER-USER -i " + bridge + " -j " + bridge + "\n" + strings.ReplaceAll(f.host, "fixture", bridge)
		return execargv.Result{Stdout: []byte(rows)}, nil
	default:
		return execargv.Result{}, errFake
	}
}

func TestManagedBuildKitDaemonFailureDoesNotHoldBuilder(t *testing.T) {
	fixture := &argvFixture{failAt: "export"}
	builder, request := testBuild(t, fixture)
	builder.managed = true
	builder.isolation.monitor.Store(true)
	builder.isolation.ready.Store(true)
	builder.diskCheck = func(string, uint64) error { return nil }
	if _, err := builder.Build(t.Context(), request); !errors.Is(err, ErrBuild) || errors.Is(err, ErrIsolationHeld) || errors.Is(err, ErrBuildInterrupted) {
		t.Fatalf("buildkitd 종료가 빌드만 실패시키지 않음: %v", err)
	}
	if err := builder.CheckAdmission(t.Context()); err != nil {
		t.Fatalf("buildkitd 종료가 신규 빌드를 보류함: %v", err)
	}
}

func TestManagedDockerDisconnectCancelsStartupCommand(t *testing.T) {
	builder, request := testBuild(t, new(argvFixture))
	builder.managed = true
	builder.isolation.monitor.Store(true)
	builder.isolation.ready.Store(true)
	builder.diskCheck = func(string, uint64) error { return nil }
	fixture := &startingBuild{argvFixture: &argvFixture{t: t}, started: make(chan struct{})}
	builder.docker = fixture
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := builder.Build(ctx, request)
		done <- err
	}()
	awaitSignal(t, ctx, fixture.started, "Docker 기동")
	builder.loseCoverage()
	select {
	case err := <-done:
		if !errors.Is(err, ErrBuildInterrupted) || !errors.Is(err, ErrIsolationHeld) {
			t.Fatalf("기동 중 구독 유실이 일시 중단으로 처리되지 않음: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("구독 유실 뒤 기동 명령이 멈추지 않음")
	}
}

type startingBuild struct {
	*argvFixture
	started chan struct{}
}

func (f *startingBuild) Run(ctx context.Context, input []byte, args ...string) (execargv.Result, error) {
	if commandName(args) == "start" {
		close(f.started)
		<-ctx.Done()
		return execargv.Result{}, ctx.Err()
	}
	return f.argvFixture.Run(ctx, input, args...)
}

func TestManagedFailedProbeDoesNotChurnOnItsOwnEvents(t *testing.T) {
	fixture := &argvFixture{failAt: "filter read"}
	builder, _ := testBuild(t, fixture)
	builder.managed = true
	builder.isolation.recovered = true
	builder.inspectIdle(t.Context(), false)
	probe := builder.isolation.probe
	if probe == nil || !builder.isolation.held {
		t.Fatal("실패한 검사가 보류 상태를 설정하지 않음")
	}
	builder.inspectIdle(t.Context(), true)
	if builder.isolation.probe != probe || !builder.isolation.held {
		t.Fatal("실패한 검사의 이벤트가 새 네트워크 생성을 반복시킴")
	}
}

func TestManagedHoldRequiresFreshProbeAfterFailedReplacement(t *testing.T) {
	fixture := new(argvFixture)
	builder, _ := testBuild(t, fixture)
	builder.managed = true
	builder.isolation.recovered = true
	builder.inspectIdle(t.Context(), false)
	old := builder.isolation.probe
	if old == nil || !builder.isolation.ready.Load() {
		t.Fatal("첫 확인 네트워크에서 수락이 열리지 않음")
	}
	fixture.failAt = "filter read"
	builder.inspectIdle(t.Context(), true)
	fixture.failAt = "network rm"
	builder.inspectIdle(t.Context(), true)
	fixture.failAt = ""
	builder.inspectIdle(t.Context(), true)
	if builder.isolation.ready.Load() || builder.isolation.probe != old {
		t.Fatal("교체 대기 중인 옛 네트워크로 보류를 해제함")
	}
	builder.isolation.nextProbe = time.Time{}
	builder.inspectIdle(t.Context(), false)
	if !builder.isolation.ready.Load() || builder.isolation.probe == old {
		t.Fatal("새 확인 네트워크를 검증한 뒤 수락이 열리지 않음")
	}
}

func TestManagedBuildCleanupFailureHoldsAdmission(t *testing.T) {
	fixture := &argvFixture{failAt: "rm"}
	builder, request := testBuild(t, fixture)
	builder.managed = true
	builder.isolation.recovered = true
	builder.isolation.monitor.Store(true)
	builder.isolation.ready.Store(true)
	builder.diskCheck = func(string, uint64) error { return nil }
	got, err := builder.Build(t.Context(), request)
	if got.Path != "" || !errors.Is(err, ErrCleanup) || !errors.Is(err, ErrIsolationHeld) {
		t.Fatalf("정리 실패가 산출물 폐기와 보류를 적용하지 않음: %v", err)
	}
	if builder.isolation.recovered || builder.isolation.ready.Load() {
		t.Fatal("잔여 세션 재정리 전에 수락을 허용함")
	}
}

func TestBuilderAnchorStopCancelsTheExport(t *testing.T) {
	builder, _ := testBuild(t, new(argvFixture))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	fixture := &reloadFixture{started: make(chan struct{}), checked: make(chan struct{}), anchorStopped: make(chan struct{})}
	builder.docker = fixture
	session := buildSession{builder: builder, stage: builder.artifactDir, name: builder.prefix + "abcdefgh"}
	done := make(chan error, 1)
	go func() {
		done <- session.export(ctx, networkFilters{}, []string{"exec", session.name, "buildctl", "build"})
	}()
	awaitSignal(t, ctx, fixture.started, "BuildKit export")
	close(fixture.anchorStopped)
	select {
	case err := <-done:
		if !errors.Is(err, ErrIsolationHeld) {
			t.Fatalf("stopped build network did not hold admission: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("BuildKit export kept running after the build network stopped")
	}
}
