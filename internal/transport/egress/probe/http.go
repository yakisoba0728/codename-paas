// Package probe sends bounded, pinned HTTP and TCP availability probes.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/codename-dev/codename/internal/platform/validate"
)

// PrivateHTTP reads only headers from an approved, IP-pinned data-plane endpoint.
func PrivateHTTP(ctx context.Context, endpoint netip.AddrPort, path string) (int, error) {
	return privateHTTP(ctx, endpoint, path, nil)
}

func privateHTTP(ctx context.Context, endpoint netip.AddrPort, path string, dial Dial) (int, error) {
	if endpoint.Port() == 0 || !validate.PrivateBackendIP(endpoint.Addr()) || !validate.HTTPProbePath(path) {
		return 0, ErrDestination
	}
	target := url.URL{Scheme: "http", Host: endpoint.String(), Path: path}
	response, err := get(ctx, target, "", dial)
	if err != nil {
		return 0, err
	}
	return response.StatusCode, response.Body.Close()
}

// LocalRoute requests a virtual host on the explicit local edge listener.
func LocalRoute(ctx context.Context, endpoint netip.AddrPort, host, header string) (int, string, error) {
	if endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() || !validate.ApplicationHostname(host) {
		return 0, "", ErrDestination
	}
	target := url.URL{Scheme: "http", Host: endpoint.String(), Path: "/"}
	response, err := get(ctx, target, host, nil)
	if err != nil {
		return 0, "", err
	}
	return response.StatusCode, response.Header.Get(header), response.Body.Close()
}

// LocalTLSRoute checks the approved Host and SNI on a loopback TLS listener.
func LocalTLSRoute(ctx context.Context, endpoint netip.AddrPort, host, header string) (int, string, error) {
	if endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() || !validate.ApplicationHostname(host) {
		return 0, "", ErrDestination
	}
	target := url.URL{Scheme: "https", Host: host, Path: "/"}
	dialer := net.Dialer{Timeout: 2 * time.Second}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(host, "443") {
			return nil, ErrDestination
		}
		return dialer.DialContext(ctx, network, endpoint.String())
	}
	response, err := get(ctx, target, host, dial)
	if err != nil {
		return 0, "", err
	}
	return response.StatusCode, response.Header.Get(header), response.Body.Close()
}

var ErrDestination = errors.New("probe destination was denied")

type Dial func(context.Context, string, string) (net.Conn, error)

func get(ctx context.Context, target url.URL, host string, dial Dial) (*http.Response, error) {
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{
		Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	if host != "" {
		request.Host = host
	}
	return client.Do(request)
}

// PrivateTCP opens and immediately closes a connection to a pinned private peer.
func PrivateTCP(ctx context.Context, endpoint netip.AddrPort) error {
	return privateTCP(ctx, endpoint, (&net.Dialer{Timeout: 2 * time.Second}).DialContext)
}

func privateTCP(ctx context.Context, endpoint netip.AddrPort, dial Dial) error {
	if endpoint.Port() == 0 || !validate.PrivateBackendIP(endpoint.Addr()) {
		return ErrDestination
	}
	connection, err := dial(ctx, "tcp", endpoint.String())
	if err != nil {
		return err
	}
	return connection.Close()
}

// PublicHTTPS checks an application hostname with system TLS trust and no redirects.
const ServiceRevisionHeader = "X-Codename-Service-Revision"

// PublicHTTPSRevision reads the service's revision from the same validated
// TLS response as its HTTP status. A missing or duplicate header has no proof.
func PublicHTTPSRevision(ctx context.Context, host, path string) (int, string, error) {
	return PublicHTTPSHeader(ctx, host, path, ServiceRevisionHeader)
}

// PublicHTTPSHeader reads a single named response header after TLS validation.
func PublicHTTPSHeader(ctx context.Context, host, path, name string) (int, string, error) {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	return publicHTTPSHeader(ctx, host, path, name, resolver.LookupNetIP, (&net.Dialer{Timeout: 2 * time.Second}).DialContext)
}

func PublicHTTPS(ctx context.Context, host, path string) (int, error) {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	networkDial := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	return publicHTTPS(ctx, host, path, resolver.LookupNetIP, networkDial)
}

func publicHTTPS(ctx context.Context, host, path string, lookup func(context.Context, string, string) ([]netip.Addr, error), networkDial Dial) (int, error) {
	status, _, err := publicHTTPSHeader(ctx, host, path, "", lookup, networkDial)
	return status, err
}

func publicHTTPSHeader(ctx context.Context, host, path, name string, lookup func(context.Context, string, string) ([]netip.Addr, error), networkDial Dial) (int, string, error) {
	if !validate.ApplicationHostname(host) || !validate.HTTPProbePath(path) {
		return 0, "", ErrDestination
	}
	target := url.URL{Scheme: "https", Host: host, Path: path}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != net.JoinHostPort(host, "443") {
			return nil, ErrDestination
		}
		addresses, err := lookup(ctx, "ip", host+".")
		if err != nil {
			return nil, err
		}
		return DialPublic(ctx, networkDial, network, "443", addresses)
	}
	response, err := get(ctx, target, "", dial)
	if err != nil {
		return 0, "", err
	}
	var revision string
	if values := response.Header.Values(name); len(values) == 1 {
		revision = values[0]
	}
	return response.StatusCode, revision, response.Body.Close()
}

// DialPublic validates the entire DNS answer before using any literal address.
func DialPublic(ctx context.Context, dial Dial, network, port string, addresses []netip.Addr) (net.Conn, error) {
	if len(addresses) == 0 || len(addresses) > 32 {
		return nil, ErrDestination
	}
	for _, ip := range addresses {
		if !validate.PublicEgressIP(ip) {
			return nil, ErrDestination
		}
	}
	var err error
	for _, ip := range addresses {
		connection, dialErr := dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return connection, nil
		}
		err = dialErr
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}
