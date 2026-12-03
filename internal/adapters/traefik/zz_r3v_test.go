package traefik

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

// R3V: data plane goes dark during a swap, so both the candidate probe and the restore probe fail.
func TestR3VRestoreFailureBlocksAndRecovers(t *testing.T) {
	f := newFixture(t)
	initial := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, initial)
	if _, err := f.apply(t, prepared, initial); err != nil {
		t.Fatal(err)
	}
	dark := true
	orig := f.renderer.probe
	f.renderer.probe = func(ctx context.Context, h runtime.ApprovedHostname) (ProbeResponse, error) {
		if dark {
			return ProbeResponse{}, errors.New("edge unreachable")
		}
		return orig(ctx, h)
	}
	next := fixtureIntent(2, "10.2.0.2")
	candidate := f.prepare(t, knownHandle(prepared), next)
	start := time.Now()
	receipt, err := f.apply(t, candidate, next)
	t.Logf("swap with dark data plane: receipt=%+v err=%v elapsed=%s recoveryRequired=%v", receipt, err, time.Since(start), f.renderer.recoveryRequired)
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("want ErrRollback, got %v", err)
	}
	active, err := f.renderer.readRegular(activePath(initial.Resource))
	known, knownErr := f.renderer.known(initial.Resource)
	if err != nil || knownErr != nil || !bytes.Equal(active, known.Document) {
		t.Fatalf("마지막 정상 파일 복구 실패: %v, %v", err, knownErr)
	}
	blocked := f.prepare(t, knownHandle(prepared), next)
	if _, err := f.apply(t, blocked, next); !errors.Is(err, ErrRollback) {
		t.Fatalf("단절 중 재적용: %v", err)
	}
	dark = false
	if _, err := f.apply(t, blocked, next); err != nil || f.renderer.recoveryRequired {
		t.Fatalf("같은 프로세스에서 재적용 실패: %v", err)
	}
}

func TestHealthProjectionOnlyUsesConfirmedEndpoints(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	explicit := runtime.ApprovedEndpoint{
		Host: "10.2.0.2", Port: 8080,
		Health: runtime.BackendHealth{Kind: runtime.ProbeHTTP, Path: "/ready", Port: 8081},
	}
	intent.Backends = append(intent.Backends, explicit)
	f.renderer.backendProbe = func(_ context.Context, endpoint runtime.ApprovedEndpoint, path string) (int, error) {
		if endpoint.Host == explicit.Host && (endpoint.Port != 8081 || path != "/ready") {
			t.Errorf("명시 헬스 입력: %+v, %s", endpoint, path)
		}
		return 404, nil
	}
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); err != nil {
		t.Fatal(err)
	}
	observation, err := f.renderer.Observe(t.Context(), intent.Resource)
	if err != nil || len(observation.Backends) != 2 || !observation.Backends[0].Ready ||
		!observation.Backends[0].Weak || observation.Backends[1].Ready || observation.Backends[1].Weak {
		t.Fatalf("백엔드 헬스 관측: %+v, %v", observation, err)
	}

	f.renderer.mu.Lock()
	known, err := f.renderer.known(intent.Resource)
	f.renderer.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	known.Backends[0].Host = "10.2.0.99"
	if _, err := f.renderer.project(t.Context(), known.routeConfig); !errors.Is(err, ErrRoute) {
		t.Fatalf("확정 집합 외 백엔드 포함: %v", err)
	}
}

func TestHealthRefreshExcludesAndRestoresApprovedBackend(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	status := new(atomic.Int32)
	status.Store(302)
	f.renderer.backendProbe = func(context.Context, runtime.ApprovedEndpoint, string) (int, error) {
		return int(status.Load()), nil
	}
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		status int32
		ready  bool
	}{{500, false}, {401, true}} {
		status.Store(item.status)
		samples := f.renderer.refreshHealth(t.Context(), nil)
		f.renderer.refreshHealth(t.Context(), samples)
		active, err := f.renderer.readRegular(activePath(intent.Resource))
		if err != nil || bytes.Contains(active, []byte(intent.Backends[0].Host)) != item.ready ||
			bytes.Contains(active, []byte("healthCheck")) {
			t.Fatalf("HTTP %d의 활성 파일: %s, %v", item.status, active, err)
		}
	}
}

func TestRestartRecoversConfigurationWithUnavailableBackends(t *testing.T) {
	f := newFixture(t)
	intent := fixtureIntent(1, "10.2.0.1")
	prepared := f.prepare(t, runtime.LastKnownRoute{}, intent)
	if _, err := f.apply(t, prepared, intent); err != nil {
		t.Fatal(err)
	}
	if err := f.renderer.Close(); err != nil {
		t.Fatal(err)
	}
	var status atomic.Int32
	status.Store(500)
	reopened, err := New(t.Context(), f.directory, func(context.Context, runtime.ApprovedHostname) (ProbeResponse, error) {
		return ProbeResponse{StatusCode: 503}, nil
	}, Options{
		EntryPoint: "web", ProbeTimeout: 50 * time.Millisecond,
		BackendProbe: func(context.Context, runtime.ApprovedEndpoint, string) (int, error) {
			return int(status.Load()), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.renderer = reopened
	active, err := reopened.readRegular(activePath(intent.Resource))
	if err != nil || bytes.Contains(active, []byte(intent.Backends[0].Host)) {
		t.Fatalf("재시작 중 장애 백엔드가 활성화됨: %s, %v", active, err)
	}
	status.Store(200)
	reopened.refreshHealth(t.Context(), nil)
	active, err = reopened.readRegular(activePath(intent.Resource))
	if err != nil || !bytes.Contains(active, []byte(intent.Backends[0].Host)) {
		t.Fatalf("재시작 뒤 백엔드 복귀 실패: %s, %v", active, err)
	}
}
