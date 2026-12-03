package rest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	openapi "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/transport/egress/management"
)

var (
	ErrOrigin     = errors.New("invalid management origin")
	ErrCA         = errors.New("invalid management CA bundle")
	ErrCredential = errors.New("invalid management credential")
	ErrConnection = errors.New("management transport failed")
)

type Client = openapi.ClientWithResponses
type API = openapi.ClientInterface

type Options struct {
	Server           string
	CAPEM            []byte
	Credential       secretvalue.Value
	Language, Accept string
}

// Origin validates and canonicalizes a management HTTPS origin or a local Unix socket URL.
func Origin(raw string) (string, error) {
	server, err := url.Parse(raw)
	if err != nil || server.Opaque != "" || server.User != nil || server.RawQuery != "" ||
		server.ForceQuery || strings.Contains(raw, "#") {
		return "", ErrOrigin
	}
	switch server.Scheme {
	case "unix":
		if server.Host != "" || !filepath.IsAbs(server.Path) || server.Path == "/" ||
			filepath.Clean(server.Path) != server.Path || strings.ContainsRune(server.Path, 0) {
			return "", ErrOrigin
		}
		server.RawPath = ""
		return server.String(), nil
	case "https":
		if server.Hostname() == "" || strings.Contains(server.Hostname(), "%") ||
			server.EscapedPath() != "" && server.EscapedPath() != "/" {
			return "", ErrOrigin
		}
		return httpsOrigin(server)
	default:
		return "", ErrOrigin
	}
}

func httpsOrigin(server *url.URL) (string, error) {
	host, port := strings.ToLower(server.Hostname()), server.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", ErrOrigin
		}
		if n != 443 {
			return "https://" + net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

// New borrows the credential until the client is closed and streams response bodies to the caller.
func New(options Options) (*Client, func(), error) {
	return newClient(options, "")
}

func newClient(options Options, forwardingAddress string) (*Client, func(), error) {
	server, err := Origin(options.Server)
	if err != nil {
		return nil, nil, err
	}
	if err := options.Credential.Reveal(validateCredential); err != nil && !errors.Is(err, secretvalue.ErrUnavailable) {
		return nil, nil, err
	}
	dest, err := url.Parse(server)
	if err != nil {
		return nil, nil, ErrOrigin
	}
	transport, err := newTransport(dest, options.CAPEM, forwardingAddress)
	if err != nil {
		return nil, nil, err
	}
	doer := &managementClient{
		transport: transport,
		scheme:    dest.Scheme, host: dest.Host, options: options,
	}
	api, err := openapi.NewClientWithResponses(dest.String(), openapi.WithHTTPClient(doer))
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrConnection
	}
	return api, transport.CloseIdleConnections, nil
}

func newTransport(dest *url.URL, ca []byte, forwardingAddress string) (*http.Transport, error) {
	transport := &http.Transport{
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    8,
		MaxResponseHeaderBytes: 32 << 10,
	}
	if dest.Scheme == "unix" {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		if ca != nil {
			return nil, ErrCA
		}
		socket := dest.Path
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		}
		*dest = url.URL{Scheme: "http", Host: "unix.invalid"}
		return transport, nil
	}
	roots, err := trustRoots(ca)
	if err != nil {
		return nil, err
	}
	transport.DialContext = management.DialContext
	if forwardingAddress != "" {
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return management.DialContext(ctx, "tcp", forwardingAddress)
		}
	}
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: dest.Hostname()}
	return transport, nil
}

func trustRoots(data []byte) (*x509.CertPool, error) {
	if data == nil {
		return nil, nil
	}
	pool := x509.NewCertPool()
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, ErrCA
	}
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, ErrCA
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, ErrCA
		}
		pool.AddCert(cert)
		data = bytes.TrimSpace(rest)
	}
	return pool, nil
}

func validateCredential(value []byte) error {
	if len(value) > 4096 || bytes.IndexFunc(value, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') &&
			!strings.ContainsRune("-._~+/=", c)
	}) >= 0 {
		return ErrCredential
	}
	return nil
}
