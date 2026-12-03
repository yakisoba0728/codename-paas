package rest

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"time"
)

const requestTimeout = 15 * time.Second

func (r *Routers) Serve(ctx context.Context, management, local net.Listener, tlsConfig *tls.Config) error {
	return r.ServeWithWebhook(ctx, management, local, nil, tlsConfig, nil)
}

func (r *Routers) ServeWithWebhook(ctx context.Context, management, local, hooks net.Listener, tlsConfig, hookTLS *tls.Config) error {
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

	var serveErr error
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
	return &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}
