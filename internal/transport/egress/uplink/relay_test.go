package uplink

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestRelayAllowsDeniesCapsAndCancels(t *testing.T) {
	t.Run("peer denied", func(t *testing.T) {
		relay, _ := testRelay(t, nil)
		conn := relayDial(t, relay)
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("denied peer read = %v", err)
		}
	})
	t.Run("forward capacity and cancel", func(t *testing.T) {
		relay, cancel := testRelay(t, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
		var held []net.Conn
		for range 128 {
			conn := relayDial(t, relay)
			var data [1]byte
			if _, err := io.ReadFull(conn, data[:]); err != nil || data[0] != 'R' {
				t.Fatalf("approved peer forwarding = %v %v", data, err)
			}
			held = append(held, conn)
		}
		excess := relayDial(t, relay)
		if _, err := excess.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("excess connection read = %v", err)
		}
		cancel()
		for _, conn := range held {
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("cancelled connection read = %v", err)
			}
		}
	})
}

func testRelay(t *testing.T, peers []netip.Addr) (string, context.CancelFunc) {
	t.Helper()
	backend, relay := listen(t), listen(t)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Write([]byte{'R'})
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, relay, backend.Addr().(*net.TCPAddr).AddrPort(), peers) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("relay did not stop after cancellation")
		}
	})
	return relay.Addr().String(), cancel
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func relayDial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}
