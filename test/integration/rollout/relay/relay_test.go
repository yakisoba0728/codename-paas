//go:build integration

package relay

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// TestRelay runs inside a disposable DinD node and forwards the fixture's
// GET probes to the nested runtime without starting a container exec per probe.
func TestRelay(t *testing.T) {
	if os.Getenv("CN_DIND_RELAY") != "1" {
		t.Skip("DinD relay process fixture")
	}
	upstream := &http.Transport{MaxIdleConnsPerHost: 24, ResponseHeaderTimeout: 1800 * time.Millisecond}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.URL.Host == "relay.invalid" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		target, err := netip.ParseAddrPort(r.URL.Host)
		if err != nil || !target.Addr().Is4() || !target.Addr().IsPrivate() || target.Port() != 8080 ||
			r.Method != http.MethodGet || r.URL.Scheme != "http" || r.URL.User != nil {
			http.Error(w, "unexpected fixture target", http.StatusBadRequest)
			return
		}
		roundTrip(w, r, upstream)
	})
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", "/run/codename-dind/relay.sock")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	t.Fatal(server.Serve(listener))
}

func roundTrip(w http.ResponseWriter, request *http.Request, upstream *http.Transport) {
	start := time.Now()
	var connected, wrote, firstByte atomic.Int64
	trace := &httptrace.ClientTrace{
		GotConn:              func(httptrace.GotConnInfo) { connected.Store(time.Since(start).Microseconds()) },
		WroteRequest:         func(httptrace.WroteRequestInfo) { wrote.Store(time.Since(start).Microseconds()) },
		GotFirstResponseByte: func() { firstByte.Store(time.Since(start).Microseconds()) },
	}
	req := request.Clone(httptrace.WithClientTrace(request.Context(), trace))
	req.RequestURI = ""
	res, err := upstream.RoundTrip(req)
	w.Header().Set("X-Fixture-Backend-Trace", fmt.Sprintf("connection_us=%d request_us=%d first_byte_us=%d",
		connected.Load(), wrote.Load(), firstByte.Load()))
	if err != nil {
		http.Error(w, "fixture backend transport failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = res.Body.Close() }()
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(res.Body, 1024))
}
