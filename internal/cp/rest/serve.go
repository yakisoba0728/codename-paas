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
	admin := httpServer(ctx, r.management)
	if tlsConfig != nil {
		admin.TLSConfig = tlsConfig.Clone()
		admin.TLSConfig.MinVersion = max(tls.VersionTLS12, tlsConfig.MinVersion)
	}
	installation := httpServer(ctx, r.unix)
	done := make(chan error, 2)
	go func() {
		if tlsConfig != nil {
			done <- admin.ServeTLS(management, "", "")
			return
		}
		done <- admin.Serve(management)
	}()
	go func() { done <- installation.Serve(local) }()

	var serveErr error
	remaining := 2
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
	serveErr = errors.Join(serveErr, stop(shutdown, admin), stop(shutdown, installation))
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
