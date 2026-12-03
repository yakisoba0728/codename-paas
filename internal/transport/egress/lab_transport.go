//go:build integration

package egress

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

// LabDNS binds an isolated integration fixture's nonstandard DNS port.
func LabDNS(endpoint string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, endpoint)
	}}
}

// LabForwardLoopback carries TLS unchanged from loopback to an isolated integration fixture.
func LabForwardLoopback(parent context.Context, target string) (string, func() error, error) {
	listener, err := (&net.ListenConfig{}).Listen(parent, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var streams sync.WaitGroup
		defer streams.Wait()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			streams.Go(func() { forwardLabConnection(ctx, conn, target) })
		}
	}()
	stop := func() error {
		cancel()
		err := listener.Close()
		<-done
		return err
	}
	return listener.Addr().String(), stop, nil
}

func forwardLabConnection(ctx context.Context, inbound net.Conn, target string) {
	defer func() { _ = inbound.Close() }()
	outbound, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		return
	}
	defer func() { _ = outbound.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = inbound.Close(); _ = outbound.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(outbound, inbound)
		_ = outbound.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(inbound, outbound)
	_ = inbound.Close()
	<-done
}

// LabLocalConnection opens an integration fixture's private Unix socket.
func LabLocalConnection(ctx context.Context, path string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", path)
}
