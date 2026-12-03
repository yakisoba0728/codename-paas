package egress

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestLocalRouteProbeKeepsVirtualHostAndDoesNotFollowRedirect(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Host != "app.example.test" || req.URL.Path != "/" {
			t.Errorf("잘못된 대상: %s %s", req.Host, req.URL.Path)
		}
		w.Header().Set("X-Revision", "expected")
		http.Redirect(w, req, "/other", http.StatusFound)
	}))
	defer server.Close()
	endpoint, err := netip.ParseAddrPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	status, revision, err := ProbeLocalRoute(t.Context(), endpoint, "app.example.test", "X-Revision")
	if err != nil || status != http.StatusFound || revision != "expected" || calls.Load() != 1 {
		t.Fatalf("결과: HTTP=%d, 리비전=%s, 요청=%d, 오류=%v", status, revision, calls.Load(), err)
	}
	if _, _, err := ProbeLocalRoute(t.Context(), endpoint, "127.0.0.1", "X-Revision"); err == nil {
		t.Fatal("IP를 가상 호스트로 수락")
	}
	if _, err := ProbePrivateHTTP(t.Context(), endpoint, "/"); err == nil {
		t.Fatal("로컬 리스너를 백엔드 대상으로 수락")
	}
}
