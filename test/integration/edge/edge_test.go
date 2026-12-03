package edge_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/egress/probe"
	"github.com/moby/moby/client"
)

type routeAction struct {
	intent runtime.RouteIntent
}

func (a routeAction) Kind() work.ActionKind            { return work.ActionApplyRoute }
func (a routeAction) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (a routeAction) RouteIntent() runtime.RouteIntent { return a.intent }

const routeHost = "edge.r3c.test"

type lab struct {
	t                    *testing.T
	address              string
	edge                 string
	engine               *client.Client
	client               *http.Client
	renderer             *traefik.Renderer
	last                 runtime.LastKnownRoute
	unavailableResponses int
}

func openLab(t *testing.T) *lab {
	t.Helper()
	root := os.Getenv("CN_R3C_EDGE_ROOT")
	if root == "" {
		t.Skip("실제 Traefik 시험은 deploy/lab/edge/run.sh로 실행합니다.")
	}
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	engine, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	l := &lab{t: t, edge: os.Getenv("CN_R3C_EDGE_CONTAINER"), engine: engine, address: os.Getenv("CN_R3C_EDGE_ADDRESS"), client: &http.Client{
		Transport: transport, Timeout: time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	renderer, err := traefik.New(t.Context(), root, func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		result, err := l.request(ctx, host)
		if err == nil && result.Revision != "" && result.StatusCode >= http.StatusInternalServerError {
			l.unavailableResponses++
		}
		return result.ProbeResponse, err
	}, traefik.Options{EntryPoint: "web", ProbeTimeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := renderer.Close(); err != nil {
			t.Error(err)
		}
	})
	l.renderer = renderer
	return l
}

type reply struct {
	traefik.ProbeResponse
	body string
}

func (l *lab) request(ctx context.Context, host runtime.ApprovedHostname) (reply, error) {
	var result reply
	status, revision, err := probe.TraefikRoute(func() (string, error) {
		state, err := testkit.DockerExecOutput(ctx, l.engine, l.edge, "wget", "-qO-", "http://127.0.0.1:8080/api/http/routers")
		if err != nil {
			return "", err
		}
		return probe.TraefikRevision(bytes.NewReader(state), string(host))
	}, func() (int, error) {
		var err error
		result, err = l.requestTraffic(ctx, host)
		return result.StatusCode, err
	})
	result.StatusCode, result.Revision = status, revision
	return result, err
}

func (l *lab) requestTraffic(ctx context.Context, host runtime.ApprovedHostname) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+l.address+"/", nil)
	if err != nil {
		return reply{}, err
	}
	req.Host = string(host)
	res, err := l.client.Do(req)
	if err != nil {
		return reply{}, err
	}
	body, readErr := io.ReadAll(io.LimitReader(res.Body, 4096))
	if res.Header.Get("X-Codename-Route-Revision") != "" {
		readErr = errors.Join(readErr, errors.New("public revision header was injected"))
	}
	closeErr := res.Body.Close()
	return reply{ProbeResponse: traefik.ProbeResponse{StatusCode: res.StatusCode}, body: string(body)}, errors.Join(readErr, closeErr)
}

func (l *lab) apply(intent runtime.RouteIntent, ready bool) {
	l.t.Helper()
	ctx := l.t.Context()
	prepared, err := l.renderer.Prepare(ctx, l.last, intent)
	if err != nil {
		l.t.Fatal(err)
	}
	receipt, err := l.renderer.Apply(ctx, l.envelope(intent), prepared)
	if receipt.Resource != intent.Resource || receipt.AppliedAt.IsZero() {
		l.t.Fatalf("rename 영수증 누락: %+v, %v", receipt, err)
	}
	if !ready {
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, traefik.ErrRollback) {
			l.t.Fatalf("후보 탐침 시간 초과 기대: %v", err)
		}
		return
	}
	if err != nil {
		l.t.Fatal(err)
	}
	observation, err := l.renderer.Observe(ctx, intent.Resource)
	if err != nil || !observation.ReadyAt.After(receipt.AppliedAt) {
		l.t.Fatalf("데이터 평면 관측=%+v, 적용=%+v, 오류=%v", observation, receipt, err)
	}
	l.t.Logf("세대 %d 적용 후 응답 관측 %s", intent.Resource.Generation, observation.ReadyAt.Sub(receipt.AppliedAt))
	l.last = runtime.LastKnownRoute(prepared)
}

func (l *lab) envelope(intent runtime.RouteIntent) runtime.VerifiedEnvelope {
	l.t.Helper()
	envelope, err := runtime.BindVerifiedEnvelope(work.WorkKey{
		InstallationID: work.ID{1}, OrganizationID: work.ID{2}, OperationID: work.ID{3}, TargetID: work.ID{4},
	}, work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{4}, AgentID: work.ID{5}},
		routeAction{intent}, work.Digest{1})
	if err != nil {
		l.t.Fatal(err)
	}
	return envelope
}

func intent(generation work.Generation, backends ...string) runtime.RouteIntent {
	value := runtime.RouteIntent{
		Resource: work.ResourceRef{ID: work.ID{6}, Generation: generation, Fence: work.ResourceFence(generation)},
		Hostname: routeHost,
	}
	for _, ip := range backends {
		value.Backends = append(value.Backends, runtime.ApprovedEndpoint{Host: ip, Port: 8080})
	}
	return value
}

func (l *lab) expectBody(want string) {
	l.t.Helper()
	result, err := l.requestTraffic(l.t.Context(), routeHost)
	if err != nil || result.StatusCode != 200 || result.body != want {
		l.t.Fatalf("응답=%+v, 오류=%v, 기대 본문=%s", result, err, want)
	}
}

func TestTraefikFileProvider(t *testing.T) {
	l := openLab(t)
	old, next, unready := os.Getenv("CN_R3C_EDGE_OLD"), os.Getenv("CN_R3C_EDGE_NEW"), os.Getenv("CN_R3C_EDGE_UNREADY")
	l.apply(intent(1, old), true)
	l.expectBody("old")
	testContinuousSwap(t, l, intent(2, next))
	testRejectedCandidate(t, l, intent(3, old))
	l.apply(intent(3, unready), false)
	if l.unavailableResponses == 0 {
		t.Fatal("실패 후보의 실제 HTTP 5xx 응답이 관측되지 않았습니다.")
	}
	l.expectBody("new")
	testHealthExclusion(t, l, intent(4, old, next))
}

type samples struct {
	old, next, abnormal, reverted int
}

func testContinuousSwap(t *testing.T, l *lab, next runtime.RouteIntent) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan samples, 1)
	started := make(chan struct{})
	go sample(ctx, l, started, done)
	<-started
	l.apply(next, true)
	l.expectBody("new")
	select {
	case <-time.After(250 * time.Millisecond):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	tally := <-done
	t.Logf("연속 요청 이전=%d 새=%d 비정상=%d 역전=%d", tally.old, tally.next, tally.abnormal, tally.reverted)
	if tally.old == 0 || tally.next == 0 || tally.abnormal != 0 || tally.reverted != 0 {
		t.Fatalf("비정상 전환 표본: %+v", tally)
	}
}

func sample(ctx context.Context, l *lab, started chan struct{}, done chan<- samples) {
	tally := samples{}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		response, err := l.requestTraffic(ctx, routeHost)
		if ctx.Err() != nil {
			break
		}
		switch {
		case err != nil || response.StatusCode != 200:
			tally.abnormal++
		case response.body == "old":
			tally.old++
			if tally.next != 0 {
				tally.reverted++
			}
		case response.body == "new":
			tally.next++
		default:
			tally.abnormal++
		}
		select {
		case <-started:
		default:
			close(started)
		}
	}
	done <- tally
}

func testRejectedCandidate(t *testing.T, l *lab, candidate runtime.RouteIntent) {
	t.Helper()
	injected := candidate
	injected.Hostname = "edge.r3c.test` ) || Host(`other.test"
	if _, err := l.renderer.Prepare(t.Context(), l.last, injected); !errors.Is(err, traefik.ErrRoute) {
		t.Fatalf("호스트 주입 후보 거부 기대: %v", err)
	}

	prepared, err := l.renderer.Prepare(t.Context(), l.last, candidate)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(os.Getenv("CN_R3C_EDGE_ROOT"), "stage", "route-"+candidate.Resource.ID.String()+".yml")
	if err := os.WriteFile(stage, []byte("http: ["), 0o644); err != nil {
		t.Fatal(err)
	}
	receipt, err := l.renderer.Apply(t.Context(), l.envelope(candidate), prepared)
	if !errors.Is(err, traefik.ErrRoute) || !receipt.AppliedAt.IsZero() {
		t.Fatalf("손상된 후보의 적용 기록=%+v, 오류=%v", receipt, err)
	}
	l.expectBody("new")
}

func testHealthExclusion(t *testing.T, l *lab, candidate runtime.RouteIntent) {
	t.Helper()
	l.apply(candidate, true)
	before := make(map[string]bool)
	for range 12 {
		result, err := l.requestTraffic(t.Context(), routeHost)
		if err != nil || result.StatusCode != 200 {
			t.Fatalf("건강한 백엔드 응답=%+v, 오류=%v", result, err)
		}
		before[result.body] = true
	}
	if len(before) != 2 || !before["old"] || !before["new"] {
		t.Fatalf("장애 주입 전 백엔드 분배: %v", before)
	}
	status := filepath.Join(os.Getenv("CN_R3C_EDGE_OLD_ROOT"), "status")
	if err := os.WriteFile(status, []byte("500\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForHealthyOnly(t, l)
	if err := os.WriteFile(status, []byte("200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("30초 안에 복구한 백엔드가 트래픽을 받지 못했습니다.")
		case <-ticker.C:
			result, err := l.requestTraffic(ctx, routeHost)
			if err == nil && result.StatusCode == 200 && result.body == "old" {
				return
			}
		}
	}
}

func waitForHealthyOnly(t *testing.T, l *lab) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	streak := 0
	for streak < 40 {
		select {
		case <-ctx.Done():
			t.Fatal("15초 안에 비정상 백엔드 제외를 관측하지 못했습니다.")
		case <-ticker.C:
			result, err := l.requestTraffic(ctx, routeHost)
			if err != nil || result.StatusCode != 200 || result.body != "new" {
				streak = 0
			} else {
				streak++
			}
		}
	}
	t.Log("헬스 실패 백엔드 제외 후 연속 정상 응답 40개")
}
