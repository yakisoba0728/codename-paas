// Package probe sends bounded, pinned HTTP and TCP availability probes.
package probe

import (
	"context"
	"crypto/sha256"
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
	status, value, _, err := LocalTLSRouteCertificate(ctx, endpoint, host, header)
	return status, value, err
}

// ServedCertificate is the leaf of a response whose chain and name verified for the requested SNI.
type ServedCertificate struct {
	LeafSHA256 [sha256.Size]byte
	NotAfter   time.Time
	ServerName string
}

// LocalTLSRouteCertificate is LocalTLSRoute that also returns the verified leaf the listener served.
func LocalTLSRouteCertificate(ctx context.Context, endpoint netip.AddrPort, host, header string) (int, string, *ServedCertificate, error) {
	if endpoint.Port() == 0 || !endpoint.Addr().IsLoopback() || !validate.ApplicationHostname(host) {
		return 0, "", nil, ErrDestination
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
		return 0, "", nil, err
	}
	served := servedCertificate(response.TLS, host)
	return response.StatusCode, response.Header.Get(header), served, response.Body.Close()
}

// servedCertificate reads the leaf of a client connection whose handshake verified the chain for host.
func servedCertificate(state *tls.ConnectionState, host string) *ServedCertificate {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.ServerName != host {
		return nil
	}
	leaf := state.PeerCertificates[0]
	return &ServedCertificate{LeafSHA256: sha256.Sum256(leaf.Raw), NotAfter: leaf.NotAfter.UTC(), ServerName: host}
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
func PublicHTTPS(ctx context.Context, host, path string) (int, error) {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	networkDial := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	return publicHTTPS(ctx, host, path, resolver.LookupNetIP, networkDial)
}

// PublicHTTPSCertificate is PublicHTTPS that also returns the leaf the handshake verified for host.
func PublicHTTPSCertificate(ctx context.Context, host, path string) (int, *ServedCertificate, error) {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	networkDial := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	status, _, served, err := publicHTTPSResponse(ctx, host, path, "", resolver.LookupNetIP, networkDial)
	return status, served, err
}

func publicHTTPS(ctx context.Context, host, path string, lookup func(context.Context, string, string) ([]netip.Addr, error), networkDial Dial) (int, error) {
	status, _, err := publicHTTPSHeader(ctx, host, path, "", lookup, networkDial)
	return status, err
}

func publicHTTPSHeader(ctx context.Context, host, path, name string, lookup func(context.Context, string, string) ([]netip.Addr, error), networkDial Dial) (int, string, error) {
	status, value, _, err := publicHTTPSResponse(ctx, host, path, name, lookup, networkDial)
	return status, value, err
}

func publicHTTPSResponse(ctx context.Context, host, path, name string, lookup func(context.Context, string, string) ([]netip.Addr, error),
	networkDial Dial) (int, string, *ServedCertificate, error) {
	if !validate.ApplicationHostname(host) || !validate.HTTPProbePath(path) {
		return 0, "", nil, ErrDestination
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
		return 0, "", nil, err
	}
	var revision string
	if values := response.Header.Values(name); len(values) == 1 {
		revision = values[0]
	}
	return response.StatusCode, revision, servedCertificate(response.TLS, host), response.Body.Close()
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
