package egress

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// ProbePrivateHTTP reads only headers from an approved, IP-pinned data-plane endpoint.
func ProbePrivateHTTP(ctx context.Context, endpoint netip.AddrPort, path string) (int, error) {
	if endpoint.Port() == 0 || !validate.PrivateBackendIP(endpoint.Addr()) || !validate.HTTPProbePath(path) {
		return 0, ErrDestination
	}
	response, err := probeHTTP(ctx, endpoint, "", path)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}

// ProbeLocalRoute requests a virtual host on the explicit local edge listener.
func ProbeLocalRoute(ctx context.Context, endpoint netip.AddrPort, host, header string) (int, string, error) {
	if endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() || !validate.ApplicationHostname(host) {
		return 0, "", ErrDestination
	}
	response, err := probeHTTP(ctx, endpoint, host, "/")
	if err != nil {
		return 0, "", err
	}
	return response.StatusCode, response.Header.Get(header), response.Body.Close()
}

func probeHTTP(ctx context.Context, endpoint netip.AddrPort, host, path string) (*http.Response, error) {
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: maxHeaders,
	}
	client := &http.Client{
		Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	probe := url.URL{Scheme: "http", Host: endpoint.String(), Path: path}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.String(), nil)
	if err != nil {
		return nil, err
	}
	if host != "" {
		request.Host = host
	}
	return client.Do(request)
}

// ProbePrivateTCP opens and immediately closes a connection to a pinned private peer.
func ProbePrivateTCP(ctx context.Context, endpoint netip.AddrPort) error {
	if endpoint.Port() == 0 || !validate.PrivateBackendIP(endpoint.Addr()) {
		return ErrDestination
	}
	connection, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return err
	}
	return connection.Close()
}
