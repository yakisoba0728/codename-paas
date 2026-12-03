package rest

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

const requestTimeout = 15 * time.Second

func (r *Routers) Serve(ctx context.Context, management, local net.Listener, tlsConfig *tls.Config) error {
	return r.ServeWithWebhook(ctx, management, local, nil, tlsConfig, nil)
}

func (r *Routers) ServeWithWebhook(ctx context.Context, management, local, hooks net.Listener, tlsConfig, hookTLS *tls.Config) (serveErr error) {
	if r.authenticationSummaries != nil {
		finish, err := r.authenticationSummaries.start(ctx)
		if err != nil {
			if ctx.Err() != nil {
				// A stop that arrives before the run is recorded ends a role that has served nothing.
				return nil
			}
			return err
		}
		defer func() { serveErr = errors.Join(serveErr, finish(serveErr == nil)) }()
	}
	admin := httpServer(ctx, r.management)
	if tlsConfig != nil {
		admin.TLSConfig = tlsConfig.Clone()
		admin.TLSConfig.MinVersion = max(tls.VersionTLS12, tlsConfig.MinVersion)
	}
	installation := httpServer(ctx, r.unix)
	done := make(chan error, 3)
	servers := []*http.Server{admin, installation}
	if hooks != nil {
		public := httpServer(ctx, r.webhook)
		servers = append(servers, public)
		go func() {
			if hookTLS != nil {
				public.TLSConfig = hookTLS.Clone()
				public.TLSConfig.MinVersion = max(tls.VersionTLS12, hookTLS.MinVersion)
				done <- public.ServeTLS(hooks, "", "")
				return
			}
			done <- public.Serve(hooks)
		}()
	}
	go func() {
		if tlsConfig != nil {
			done <- admin.ServeTLS(management, "", "")
			return
		}
		done <- admin.Serve(management)
	}()
	go func() { done <- installation.Serve(local) }()

	remaining := len(servers)
	select {
	case <-ctx.Done():
	case serveErr = <-done:
		remaining--
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		serveErr = errors.Join(serveErr, stop(shutdown, server))
	}
	for range remaining {
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			serveErr = errors.Join(serveErr, err)
		}
	}
	return serveErr
}

func stop(ctx context.Context, server *http.Server) error {
	if err := server.Shutdown(ctx); err != nil {
		return errors.Join(err, server.Close())
	}
	return nil
}

func httpServer(ctx context.Context, handler http.Handler) *http.Server {
	var mu sync.Mutex
	pending := make(map[net.Conn]struct{})
	server := &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnState: func(conn net.Conn, state http.ConnState) {
			mu.Lock()
			defer mu.Unlock()
			if state != http.StateNew {
				delete(pending, conn)
				return
			}
			if pending == nil {
				_ = conn.Close()
				return
			}
			pending[conn] = struct{}{}
		},
	}
	// A connection that has yet to send its first request can outlast the shutdown deadline.
	server.RegisterOnShutdown(func() {
		mu.Lock()
		defer mu.Unlock()
		for conn := range pending {
			_ = conn.Close()
		}
		pending = nil
	})
	return server
}
