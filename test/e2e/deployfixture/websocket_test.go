//go:build linux && integration

package deployfixture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/test/fixtures/websocket"
)

func echoWebSocket(w http.ResponseWriter, req *http.Request) {
	accept := websocket.AcceptKey(req.Header.Get("Sec-WebSocket-Key"))
	if accept == "" || req.Header.Get("Sec-WebSocket-Version") != "13" ||
		!strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	conn, stream, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	_, err = fmt.Fprintf(stream, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	if err != nil || stream.Flush() != nil {
		return
	}
	message, err := websocket.ReadText(stream, true)
	if err == nil {
		_ = websocket.WriteText(conn, message, false)
	}
}

func TestWorkloadEchoesWebSocketThroughTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(echoWebSocket))
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	const accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	res, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	stream, ok := res.Body.(io.ReadWriteCloser)
	if !ok || res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Sec-WebSocket-Accept") != accept {
		t.Fatal("WebSocket 핸드셰이크가 실패했습니다")
	}
	message := strings.Repeat("연결", 22)
	if err := websocket.WriteText(stream, message, true); err != nil {
		t.Fatal(err)
	}
	reply, err := websocket.ReadText(stream, false)
	if err != nil || reply != message {
		t.Fatalf("TLS WebSocket 응답이 보낸 프레임과 다릅니다: %v", err)
	}
}
