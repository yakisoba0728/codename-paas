package agentwire

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"time"

	"connectrpc.com/connect"
	"github.com/codename-dev/codename/internal/gen/agent/v1/agentv1connect"
)

var ErrTLS = errors.New("invalid agent TLS configuration")

func ServerTLS(certificate tls.Certificate, roots *x509.CertPool) *tls.Config {
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
		Certificates: []tls.Certificate{certificate},
	}
	if roots != nil {
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = roots.Clone()
	}
	return config
}

func clientTLS(root *x509.Certificate, fingerprint [32]byte) (*tls.Config, error) {
	if root == nil || !root.IsCA || sha256.Sum256(root.Raw) != fingerprint {
		return nil, ErrTLS
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}, nil
}

func client(address string, config *tls.Config) (*http.Client, error) {
	target, err := url.Parse(address)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" ||
		target.User != nil || target.RawQuery != "" || target.Fragment != "" || target.Path != "" {
		return nil, ErrTLS
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: config, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type Client struct {
	http    *http.Client
	service agentv1connect.AgentServiceClient
}

func NewClient(address string, root *x509.Certificate, fingerprint [32]byte, identity tls.Certificate) (*Client, error) {
	config, err := clientTLS(root, fingerprint)
	if err != nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, ErrTLS
	}
	config.Certificates = []tls.Certificate{identity}
	transport, err := client(address, config)
	if err != nil {
		return nil, err
	}
	return &Client{transport, agentv1connect.NewAgentServiceClient(transport, address,
		connect.WithCodec(canonicalProto{}), connect.WithReadMaxBytes(frameBytes), connect.WithSendMaxBytes(frameBytes))}, nil
}

func (c *Client) Open(ctx context.Context) Stream {
	return clientStream{c.service.Connect(ctx)}
}

func (c *Client) CloseIdleConnections() { c.http.CloseIdleConnections() }
