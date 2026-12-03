package rest

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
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
				if !takeWebhookRequest(l, now, h, p) {
					t.Fatal("initial webhook burst was rejected")
				}
			}
			h := hook
			if key == "peer" {
				h = other
			}
			if takeWebhookRequest(l, now, h, ip) || !takeWebhookRequest(l, now.Add(time.Second), h, ip) {
				t.Fatal("webhook limit did not reject then recover after refill")
			}
		})
	}
}

func TestWebhookLimitsConcurrentRequestsBeforeTransfer(t *testing.T) {
	hook := "00000000-0000-4000-8000-000000000011"
	request := func(body io.Reader) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/hooks/github/"+hook, body)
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
	for i := range 4 {
		r := request(strings.NewReader("{}"))
		r.RemoteAddr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 1024).String()
		go router.ServeHTTP(newWebhookRecorder(), r)
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("webhook handler did not start")
		}
	}
	recorder := newWebhookRecorder()
	transfer := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		router.ServeHTTP(recorder, request(&slowWebhookBody{Reader: strings.NewReader("{}"), started: transfer, unblock: release}))
		close(done)
	}()
	select {
	case <-done:
		if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") == "" {
			t.Fatalf("webhook saturation returned HTTP %d, body %s", recorder.Code, recorder.Body)
		}
	case <-transfer:
		t.Fatal("saturated webhook started its body transfer")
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
		writer := newWebhookRecorder()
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
			writer := newWebhookRecorder()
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

func takeWebhookRequest(l *webhookLimiter, now time.Time, hook work.ID, peer netip.Addr) bool {
	if !l.enter(now, hook, peer) {
		return false
	}
	l.leave(peer)
	return true
}

func TestWebhookPeerLimitBeforeGlobalTokensAndSlots(t *testing.T) {
	l := newWebhookLimiter()
	now := time.Unix(100, 0)
	peer := netip.MustParseAddr("192.0.2.1")
	other := netip.MustParseAddr("192.0.2.2")
	for i := range 16 {
		if !takeWebhookRequest(l, now, work.ID{1, byte(i)}, peer) {
			t.Fatal("첫 피어의 허용량을 모두 쓸 수 없었음")
		}
	}
	for i := range 32 {
		if l.enter(now, work.ID{2, byte(i)}, peer) {
			t.Fatal("한도를 넘긴 피어가 처리 슬롯을 점유함")
		}
	}
	for i := range 16 {
		if !takeWebhookRequest(l, now, work.ID{3, byte(i)}, other) {
			t.Fatal("거부된 요청이 다른 피어의 전역 토큰 또는 처리 슬롯을 소모함")
		}
	}
}

func TestWebhookGlobalLimitAcrossDistinctHooksAndPeers(t *testing.T) {
	l := newWebhookLimiter()
	now := time.Unix(100, 0)
	status := func(i int) int {
		hook := work.ID{6: 0x40, 8: 0x80, 15: byte(i)}
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
		r.RemoteAddr = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 1024).String()
		rec := httptest.NewRecorder()
		l.serveAt(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
			func() time.Time { return now })(rec, scopedWebhookRequest(r, hook))
		return rec.Code
	}
	for i := 1; i <= 32; i++ {
		if got := status(i); got != http.StatusNoContent {
			t.Fatalf("%d번째 요청의 상태: %d", i, got)
		}
	}
	if got := status(33); got != http.StatusTooManyRequests {
		t.Fatalf("전역 한도를 넘은 요청의 상태: %d", got)
	}
	now = now.Add(time.Second)
	if got := status(33); got != http.StatusNoContent {
		t.Fatalf("전역 버킷 보충 뒤 요청의 상태: %d", got)
	}
}

func scopedWebhookRequest(request *http.Request, hook work.ID) *http.Request {
	route := chi.NewRouteContext()
	route.URLParams.Add("hookId", hook.String())
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}

func TestWebhookSlowBodiesLeaveSlotsForAnotherPeer(t *testing.T) {
	started, unblock := make(chan struct{}, 4), make(chan struct{})
	defer close(unblock)
	send := webhookSender(t, webhookRouter(func(context.Context, ports.GitHubDelivery) (bool, error) { return true, nil }), started, unblock)
	for range 2 {
		awaitStalledWebhook(t, send("192.0.2.1:1024", true), started)
	}
	for range 2 {
		select {
		case got := <-send("192.0.2.1:2048", true):
			if got != http.StatusTooManyRequests {
				t.Fatalf("같은 피어의 추가 요청 상태: %d", got)
			}
		case <-started:
			t.Fatal("동시 상한을 넘긴 피어의 본문을 읽음")
		case <-time.After(time.Second):
			t.Fatal("동시 상한 거부가 지연됨")
		}
	}
	select {
	case got := <-send("192.0.2.2:1024", false):
		if got != http.StatusAccepted {
			t.Fatalf("다른 피어의 정상 요청 상태: %d", got)
		}
	case <-time.After(time.Second):
		t.Fatal("다른 피어가 느린 본문 읽기를 기다림")
	}
}

// Stalled bodies from as many senders as there are processing slots used to turn every other delivery away.
func TestWebhookStalledBodiesLeaveProcessingToOtherPeers(t *testing.T) {
	started, unblock := make(chan struct{}, 8), make(chan struct{})
	defer close(unblock)
	send := webhookSender(t, webhookRouter(func(context.Context, ports.GitHubDelivery) (bool, error) { return true, nil }), started, unblock)
	for _, peer := range []string{"192.0.2.1:1024", "192.0.2.1:1025", "[2001:db8::1]:1024", "[2001:db8::2]:1024",
		"198.51.100.1:1024", "198.51.100.1:1025", "[2001:db8:0:1::1]:1024", "[2001:db8:0:1::2]:1024"} {
		awaitStalledWebhook(t, send(peer, true), started)
	}
	// Addresses of one IPv6 /64 are a single sender.
	select {
	case got := <-send("[2001:db8::3]:1024", true):
		if got != http.StatusTooManyRequests {
			t.Fatalf("같은 /64의 세 번째 주소 상태: %d", got)
		}
	case <-started:
		t.Fatal("같은 /64의 세 번째 주소가 본문 읽기에 도달함")
	case <-time.After(time.Second):
		t.Fatal("같은 /64의 동시 상한 거부가 지연됨")
	}
	select {
	case got := <-send("192.0.2.2:1024", false):
		if got != http.StatusAccepted {
			t.Fatalf("느린 본문들이 대기하는 동안 다른 피어의 정상 전달 상태: %d", got)
		}
	case <-time.After(time.Second):
		t.Fatal("다른 피어의 정상 전달이 느린 본문을 기다림")
	}
}

func TestWebhookAdmitsABoundedNumberOfTransfers(t *testing.T) {
	l := newWebhookLimiter()
	now := time.Unix(100, 0)
	peer := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }
	for i := range webhookAdmissions {
		if !l.enter(now, work.ID{1, byte(i)}, peer(i/webhookPeerConcurrency)) {
			t.Fatalf("%d번째 전송이 거부됨", i+1)
		}
	}
	// The global bucket has refilled by then, so only the admission bound stands in the way.
	now = now.Add(time.Second)
	if l.enter(now, work.ID{2}, peer(100)) {
		t.Fatal("접수 상한을 넘긴 전송을 받음")
	}
	l.leave(peer(0))
	if !l.enter(now, work.ID{2}, peer(100)) {
		t.Fatal("끝난 전송의 자리를 다시 쓰지 못함")
	}
}

func TestWebhookProcessesABoundedNumberOfReadBodies(t *testing.T) {
	started, unblock := make(chan struct{}, webhookConcurrency+1), make(chan struct{})
	processing, release := make(chan struct{}, webhookConcurrency+1), make(chan struct{})
	send := webhookSender(t, webhookRouter(func(context.Context, ports.GitHubDelivery) (bool, error) {
		processing <- struct{}{}
		<-release
		return true, nil
	}), started, unblock)
	results := make(chan int, webhookConcurrency+1)
	for i := range webhookConcurrency + 1 {
		done := send(netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 1024).String(), true)
		awaitStalledWebhook(t, done, started)
		go func() { results <- <-done }()
	}
	close(unblock)
	for range webhookConcurrency {
		select {
		case <-processing:
		case <-time.After(time.Second):
			t.Fatal("읽기를 마친 전달이 처리에 들어가지 않음")
		}
	}
	select {
	case got := <-results:
		if got != http.StatusTooManyRequests {
			t.Fatalf("처리 칸이 찬 뒤 읽기를 마친 전달 상태: %d", got)
		}
	case <-processing:
		t.Fatal("처리 상한을 넘겨 처리에 들어감")
	case <-time.After(time.Second):
		t.Fatal("처리 상한 거부가 지연됨")
	}
	close(release)
	for range webhookConcurrency {
		if got := <-results; got != http.StatusAccepted {
			t.Fatalf("처리 중이던 전달 상태: %d", got)
		}
	}
	if got := <-send("192.0.2.9:1024", false); got != http.StatusAccepted {
		t.Fatalf("처리가 끝난 뒤의 전달 상태: %d", got)
	}
}

func TestWebhookBodyDeadlineEndsAStalledTransferOnly(t *testing.T) {
	const bodyTimeout = 100 * time.Millisecond
	var processed atomic.Int32
	router := chi.NewRouter()
	router.Post(webhookPath, rawWebhook(func(ctx context.Context, _ ports.GitHubDelivery) (bool, error) {
		processed.Add(1)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(4 * bodyTimeout):
			return true, nil
		}
	}, bodyTimeout))
	server := httptest.NewServer(router)
	defer server.Close()
	if got := webhookStatusLine(t, server, ""); !strings.HasPrefix(got, "HTTP/1.1 400 ") || processed.Load() != 0 {
		t.Fatalf("본문을 보내지 않은 전달: %q, 처리 %d건", got, processed.Load())
	}
	if got := webhookStatusLine(t, server, "{}"); !strings.HasPrefix(got, "HTTP/1.1 202 ") {
		t.Fatalf("본문 기한보다 오래 걸린 처리: %q", got)
	}
	product := httptest.NewServer(webhookRouter(func(context.Context, ports.GitHubDelivery) (bool, error) { return true, nil }))
	defer product.Close()
	if got := webhookStatusLine(t, product, "{}"); !strings.HasPrefix(got, "HTTP/1.1 202 ") {
		t.Fatalf("제품 라우터의 실제 연결 전달: %q", got)
	}
}

// webhookStatusLine sends a delivery that declares a two-byte body over a real connection.
func webhookStatusLine(t *testing.T, server *httptest.Server, body string) string {
	t.Helper()
	conn, err := testkit.LoopbackDialer(netip.MustParseAddr("127.0.0.1"))(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = io.WriteString(conn, "POST /api/v1/hooks/github/00000000-0000-4000-8000-000000000011 HTTP/1.1\r\nHost: hooks\r\n"+
		"Content-Type: application/json\r\nX-GitHub-Event: ping\r\nX-GitHub-Delivery: 00000000-0000-4000-8000-000000000012\r\n"+
		"X-Hub-Signature-256: sha256="+strings.Repeat("a", 64)+"\r\nContent-Length: 2\r\n\r\n"+body)
	if err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("응답이 오지 않음: %v", err)
	}
	return line
}

func TestWebhookRefusesAConnectionWithoutReadDeadline(t *testing.T) {
	router := chi.NewRouter()
	router.Post(webhookPath, rawWebhook(func(context.Context, ports.GitHubDelivery) (bool, error) {
		t.Error("기한을 걸 수 없는 연결의 전달을 처리함")
		return true, nil
	}, time.Second))
	started, unblock := make(chan struct{}, 1), make(chan struct{})
	close(unblock)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, webhookTestRequest(t, "192.0.2.1:1024", webhookTestBody(started, unblock, true)))
	if recorder.Code != http.StatusInternalServerError || len(started) != 0 {
		t.Fatalf("기한 없는 연결: HTTP %d, 본문 읽기 %d회", recorder.Code, len(started))
	}
}

// webhookRecorder accepts the body deadline, which a plain recorder has no connection to carry.
type webhookRecorder struct{ *httptest.ResponseRecorder }

func newWebhookRecorder() webhookRecorder { return webhookRecorder{httptest.NewRecorder()} }

func (webhookRecorder) SetReadDeadline(time.Time) error { return nil }

func webhookTestRequest(t *testing.T, peer string, body io.Reader) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		"/api/v1/hooks/github/00000000-0000-4000-8000-000000000011", body)
	r.RemoteAddr = peer
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-GitHub-Event", "ping")
	r.Header.Set("X-GitHub-Delivery", "00000000-0000-4000-8000-000000000012")
	r.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("a", 64))
	return r
}

// webhookSender delivers from a peer; a slow delivery stalls in its body until unblock closes.
func webhookSender(t *testing.T, router http.Handler, started chan<- struct{}, unblock <-chan struct{}) func(peer string, slow bool) <-chan int {
	t.Helper()
	return func(peer string, slow bool) <-chan int {
		done := make(chan int, 1)
		go func() {
			rec := newWebhookRecorder()
			router.ServeHTTP(rec, webhookTestRequest(t, peer, webhookTestBody(started, unblock, slow)))
			done <- rec.Code
		}()
		return done
	}
}

func awaitStalledWebhook(t *testing.T, done <-chan int, started <-chan struct{}) {
	t.Helper()
	select {
	case <-started:
	case got := <-done:
		t.Fatalf("느린 전달이 본문 읽기에 도달하지 않음: %d", got)
	case <-time.After(time.Second):
		t.Fatal("본문 읽기에 도달하지 않음")
	}
}

func webhookTestBody(started chan<- struct{}, unblock <-chan struct{}, slow bool) io.Reader {
	body := strings.NewReader("{}")
	if !slow {
		return body
	}
	return &slowWebhookBody{Reader: body, started: started, unblock: unblock}
}

type slowWebhookBody struct {
	io.Reader
	started chan<- struct{}
	unblock <-chan struct{}
}

func (b *slowWebhookBody) Read(p []byte) (int, error) {
	if b.started != nil {
		b.started <- struct{}{}
		b.started = nil
		<-b.unblock
	}
	return b.Reader.Read(p)
}
