//go:build integration

package edge_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestCTHC01(t *testing.T) {
	backend := os.Getenv("CN_R3C_EDGE_HEALTH")
	statusFile := os.Getenv("CN_R3C_EDGE_HEALTH_STATUS")
	if backend == "" || statusFile == "" {
		t.Skip("CT-HC-01에는 deploy/lab/edge/run.sh의 HTTP 상태 픽스처가 필요합니다.")
	}

	t.Run("no_traefik_healthcheck", func(t *testing.T) {
		l := openLab(t)
		setHealthStatus(t, statusFile, http.StatusOK)
		candidate := healthRoute(80, backend)
		l.apply(candidate, true)
		config := filepath.Join(os.Getenv("CN_R3C_EDGE_ROOT"), "dynamic", "route-"+candidate.Resource.ID.String()+".yml")
		data, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("healthCheck")) {
			t.Fatal("CT-HC-01: Traefik 자체 healthCheck가 렌더됨")
		}
	})

	for _, item := range []struct {
		id     byte
		status int
	}{{81, http.StatusUnauthorized}, {82, http.StatusNotFound}, {83, http.StatusFound}} {
		status := item.status
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			l := openLab(t)
			setHealthStatus(t, statusFile, status)
			candidate := healthRoute(item.id, backend)
			l.apply(candidate, true)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			for ctx.Err() == nil {
				result, err := l.requestTraffic(ctx, candidate.Hostname)
				if ctx.Err() != nil {
					break
				}
				if err != nil || result.StatusCode != status || result.body != "health" {
					t.Fatalf("CT-HC-01: HTTP %d 백엔드 응답 불일치: 상태=%d 본문=%q 오류=%v",
						status, result.StatusCode, result.body, err)
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}

	t.Run("exclusion_and_recovery", func(t *testing.T) {
		l := openLab(t)
		setHealthStatus(t, statusFile, http.StatusOK)
		candidate := healthRoute(84, backend, os.Getenv("CN_R3C_EDGE_NEW"))
		l.apply(candidate, true)
		awaitHealth(t, l, candidate.Hostname, "health", 15*time.Second, 1)
		setHealthStatus(t, statusFile, http.StatusInternalServerError)
		awaitHealth(t, l, candidate.Hostname, "new", 15*time.Second, 12)
		setHealthStatus(t, statusFile, http.StatusOK)
		awaitHealth(t, l, candidate.Hostname, "health", 30*time.Second, 1)
	})
}

func healthRoute(id byte, backends ...string) runtime.RouteIntent {
	candidate := intent(1, backends...)
	candidate.Hostname = runtime.ApprovedHostname(fmt.Sprintf("health-%d.r3c.test", id))
	candidate.Resource.ID = work.ID{id}
	return candidate
}

func setHealthStatus(t *testing.T, path string, status int) {
	t.Helper()
	if err := os.WriteFile(path+".next", []byte(strconv.Itoa(status)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".next", path); err != nil {
		t.Fatal(err)
	}
}

func awaitHealth(t *testing.T, l *lab, host runtime.ApprovedHostname, body string, timeout time.Duration, streak int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	consecutive := 0
	for ctx.Err() == nil {
		result, err := l.requestTraffic(ctx, host)
		if err == nil && result.StatusCode == http.StatusOK && result.body == body {
			consecutive++
			if consecutive == streak {
				return
			}
		} else {
			consecutive = 0
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	t.Fatalf("CT-HC-01: %s 안에 %q 응답 %d회 연속 관측 실패", timeout, body, streak)
}
