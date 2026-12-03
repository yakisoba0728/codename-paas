package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestWebhookLimitsRequestsByHookAndPeer(t *testing.T) {
	now := time.Unix(100, 0)
	hook, other := work.ID{1}, work.ID{2}
	ip := netip.MustParseAddr("192.0.2.1")
	for _, key := range []string{"hook", "peer"} {
		t.Run(key, func(t *testing.T) {
			l := newWebhookLimiter()
			for i := range 16 {
				h, p := hook, ip
				if key == "hook" {
					p = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 2)})
				} else {
					h = work.ID{3, byte(i)}
				}
				if !l.allow(now, h, p) {
					t.Fatal("initial webhook burst was rejected")
				}
			}
			h := hook
			if key == "peer" {
				h = other
			}
			if l.allow(now, h, ip) || !l.allow(now.Add(time.Second), h, ip) {
				t.Fatal("webhook limit did not reject then recover after refill")
			}
		})
	}
}

func TestWebhookLimitsConcurrentRequestsBeforeTransfer(t *testing.T) {
	hook := "00000000-0000-4000-8000-000000000011"
	request := func() *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/hooks/github/"+hook, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-GitHub-Event", "ping")
		r.Header.Set("X-GitHub-Delivery", "00000000-0000-4000-8000-000000000012")
		r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("a", 64))
		return r
	}
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{}, 5)
	router := webhookRouter(func(ctx context.Context, _ ports.GitHubDelivery) (bool, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return true, nil
	})
	for range 4 {
		go router.ServeHTTP(httptest.NewRecorder(), request())
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("webhook handler did not start")
		}
	}
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		router.ServeHTTP(recorder, request())
		close(done)
	}()
	select {
	case <-done:
		if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") == "" {
			t.Fatalf("webhook saturation returned HTTP %d, body %s", recorder.Code, recorder.Body)
		}
	case <-started:
		t.Fatal("saturated webhook reached the receiver")
	case <-time.After(time.Second):
		t.Fatal("saturated webhook did not return promptly")
	}
}

func TestPublicWebhookPreservesSignedBytesAndBoundsInput(t *testing.T) {
	const hook = "00000000-0000-4000-8000-000000000011"
	const delivery = "00000000-0000-4000-8000-000000000012"
	const raw = "{\n  \"ref\": \"refs/heads/main\"\n}\n"
	var calls int
	router := webhookRouter(func(_ context.Context, input ports.GitHubDelivery) (bool, error) {
		calls++
		if string(input.Body) != raw || input.DeliveryID.String() != delivery || input.HookID.String() != hook {
			t.Fatal("접수 전에 서명 원문이나 전달 식별자가 변경됨")
		}
		return calls == 1, nil
	})
	request := func(body string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/hooks/github/"+hook, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-GitHub-Event", "push")
		r.Header.Set("X-GitHub-Delivery", delivery)
		r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("a", 64))
		return r
	}
	for _, expected := range []string{`"deduplicated":false`, `"deduplicated":true`} {
		writer := httptest.NewRecorder()
		router.ServeHTTP(writer, request(raw))
		if writer.Code != http.StatusAccepted || !strings.Contains(writer.Body.String(), expected) {
			t.Fatalf("웹훅 응답 %d %s", writer.Code, writer.Body)
		}
	}
	for _, row := range []struct {
		name, body    string
		status        int
		header, value string
	}{
		{"empty", "", http.StatusBadRequest, "", ""},
		{"too-large", strings.Repeat("x", 1<<20+1), http.StatusRequestEntityTooLarge, "", ""},
		{"duplicate-signature", raw, http.StatusBadRequest, "X-Hub-Signature-256", ""},
		{"duplicate-type", raw, http.StatusUnsupportedMediaType, "Content-Type", ""},
		{"uppercase-signature", raw, http.StatusBadRequest, "X-Hub-Signature-256", "sha256=" + strings.Repeat("A", 64)},
		{"missing-signature-prefix", raw, http.StatusBadRequest, "X-Hub-Signature-256", strings.Repeat("a", 64)},
		{"event-not-supported", raw, http.StatusBadRequest, "X-GitHub-Event", "pull_request"},
	} {
		t.Run(row.name, func(t *testing.T) {
			writer := httptest.NewRecorder()
			req := request(row.body)
			if row.value != "" {
				req.Header.Set(row.header, row.value)
			} else if row.header != "" {
				req.Header.Add(row.header, "invalid")
			}
			router.ServeHTTP(writer, req)
			if writer.Code != row.status || writer.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("웹훅 차단 응답 %d %s", writer.Code, writer.Body)
			}
		})
	}
	closed := httptest.NewRecorder()
	webhookRouter(nil).ServeHTTP(closed, request(raw))
	if calls != 2 || closed.Code != http.StatusNotFound {
		t.Fatal("비공개 리스너가 웹훅을 접수함")
	}
}
