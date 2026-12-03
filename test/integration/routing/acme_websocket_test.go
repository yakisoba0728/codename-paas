//go:build integration

package routing_test

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const webSocketKey = "dGhlIHNhbXBsZSBub25jZQ=="
const webSocketAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

func (l *lab) startACMEApplication(bridge string) runtime.ApprovedEndpoint {
	l.t.Helper()
	ctx := l.t.Context()
	info, err := l.bridge.NetworkInspect(ctx, bridge, client.NetworkInspectOptions{})
	check(l.t, err)
	if len(info.Network.IPAM.Config) != 1 {
		l.t.Fatal("시험 네트워크에 IPv4 게이트웨이가 하나 필요합니다.")
	}
	gateway := info.Network.IPAM.Config[0].Gateway
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(gateway.String(), "0"))
	check(l.t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "acme application")
	})
	mux.HandleFunc("GET /socket", serveTestWebSocket)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() { _ = server.Serve(listener) }()
	l.t.Cleanup(func() { check(l.t, server.Close()) })
	address := netip.MustParseAddrPort(listener.Addr().String())
	return runtime.ApprovedEndpoint{Host: address.Addr().String(), Port: address.Port()}
}

func serveTestWebSocket(w http.ResponseWriter, request *http.Request) {
	if request.Header.Get("Sec-WebSocket-Key") != webSocketKey || request.Header.Get("Upgrade") != "websocket" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	conn, stream, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Minute))
	_, _ = stream.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " +
		webSocketAccept + "\r\n\r\n")
	if err := stream.Flush(); err != nil {
		return
	}
	var frame [6]byte
	for {
		if _, err := io.ReadFull(stream, frame[:]); err != nil || frame[0] != 0x89 || frame[1] != 0x80 {
			return
		}
		if _, err := conn.Write([]byte{0x8a, 0}); err != nil {
			return
		}
	}
}

func (p acmeProbe) openWebSocket(t *testing.T) io.ReadWriteCloser {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+p.address+"/socket", nil)
	check(t, err)
	req.Host = acmeHost
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", webSocketKey)
	client := &http.Client{Transport: p.client.Transport}
	res, err := client.Do(req)
	check(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	stream, ok := res.Body.(io.ReadWriteCloser)
	if !ok || res.StatusCode != http.StatusSwitchingProtocols || res.Header.Get("Sec-WebSocket-Accept") != webSocketAccept {
		t.Fatalf("WSS 업그레이드 실패: 상태=%d", res.StatusCode)
	}
	return stream
}

func checkWebSocket(t *testing.T, stream io.ReadWriter) {
	t.Helper()
	frame := [6]byte{0x89, 0x80}
	_, _ = rand.Read(frame[2:])
	_, err := stream.Write(frame[:])
	check(t, err)
	var response [2]byte
	_, err = io.ReadFull(stream, response[:])
	check(t, err)
	if response != [2]byte{0x8a, 0} {
		t.Fatalf("잘못된 WSS pong: %x", response)
	}
}
