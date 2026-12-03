// Package uplink forwards a restricted TCP listener to one private workload endpoint.
package uplink

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
)

const Port = 18090

var errConfiguration = errors.New("invalid workload uplink configuration")

// Run accepts a private backend address followed by the approved edge IPs.
func Run(ctx context.Context, args []string) error {
	if len(args) < 2 || len(args) > 129 {
		return errConfiguration
	}
	backend, err := netip.ParseAddrPort(args[0])
	if err != nil || !validate.PrivateBackendIP(backend.Addr()) || backend.Port() == 0 {
		return errConfiguration
	}
	peers := make([]netip.Addr, 0, len(args)-1)
	for _, raw := range args[1:] {
		peer, err := netip.ParseAddr(raw)
		if err != nil || !validate.PrivateBackendIP(peer) || slices.Contains(peers, peer) {
			return errConfiguration
		}
		peers = append(peers, peer)
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", ":"+strconv.Itoa(Port))
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	return serve(ctx, listener, backend, peers, 30*time.Second)
}

func serve(parent context.Context, listener net.Listener, backend netip.AddrPort, peers []netip.Addr, grace time.Duration) error {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	defer cancel()
	closeListener := context.AfterFunc(parent, func() { _ = listener.Close() })
	defer closeListener()
	var workers sync.WaitGroup
	defer func() {
		if parent.Err() == nil || grace == 0 {
			cancel()
			workers.Wait()
			return
		}
		// The Docker stop timeout may end the grace period sooner.
		deadline := time.AfterFunc(grace, cancel)
		defer deadline.Stop()
		workers.Wait()
	}()
	slots := make(chan struct{}, 128)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if parent.Err() != nil {
				return nil
			}
			return err
		}
		peer, ok := connection.RemoteAddr().(*net.TCPAddr)
		if !ok || !slices.Contains(peers, peer.AddrPort().Addr().Unmap()) {
			_ = connection.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				forward(ctx, connection, backend)
			})
		default:
			_ = connection.Close()
		}
	}
}

func forward(ctx context.Context, connection net.Conn, backend netip.AddrPort) {
	defer func() { _ = connection.Close() }()
	upstream, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", backend.String())
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	stop := context.AfterFunc(ctx, func() {
		_ = upstream.Close()
		_ = connection.Close()
	})
	defer stop()
	var transfers sync.WaitGroup
	transfers.Go(func() { transfer(upstream, connection) })
	transfer(connection, upstream)
	transfers.Wait()
}

func transfer(dst, src net.Conn) {
	if _, err := io.Copy(dst, src); err != nil {
		_ = src.Close()
		_ = dst.Close()
		return
	}
	if tcp, ok := dst.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}
