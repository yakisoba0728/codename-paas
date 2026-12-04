package management

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestDialContextRequiresTCP(t *testing.T) {
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	address := listener.Addr().String()
	conn, err := DialContext(t.Context(), "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if conn.RemoteAddr().String() != address {
		t.Fatalf("connected to %s, want %s", conn.RemoteAddr(), address)
	}
	if wrong, err := DialContext(t.Context(), "udp", address); !errors.Is(err, net.UnknownNetworkError("udp")) || wrong != nil {
		if wrong != nil {
			_ = wrong.Close()
		}
		t.Fatalf("non-TCP connect = %v, error=%v", wrong, err)
	}
}

func TestDialUnixContextConnectsToTheRequestedSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.sock")
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	conn, err := DialUnixContext(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if addr := conn.RemoteAddr(); addr.Network() != "unix" || addr.String() != path {
		t.Fatalf("connected to %s %s, want %s", addr.Network(), addr, path)
	}
}
