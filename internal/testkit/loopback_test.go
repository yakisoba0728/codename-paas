package testkit

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLoopbackDialerBindsLoopbackSource(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	source := netip.MustParseAddr("127.0.0.2")
	conn, err := LoopbackDialer(source)(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if got, err := netip.ParseAddrPort(peer.RemoteAddr().String()); err != nil || got.Addr() != source {
		t.Fatalf("listener saw peer %s, want %s", peer.RemoteAddr(), source)
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, refused := range []struct{ source, network, address string }{
		{"127.0.0.2", "tcp", "192.0.2.1:80"},
		{"127.0.0.2", "tcp", "localhost:80"},
		{"127.0.0.2", "udp", listener.Addr().String()},
		{"192.0.2.1", "tcp", listener.Addr().String()},
	} {
		if _, err := LoopbackDialer(netip.MustParseAddr(refused.source))(ctx, refused.network, refused.address); !errors.Is(err, errNotLoopback) {
			t.Errorf("%s from %s to %s: err = %v, want a loopback refusal", refused.network, refused.source, refused.address, err)
		}
	}
}
