package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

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
