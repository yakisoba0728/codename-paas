package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports/outbound"
)

const (
	callTimeout     = 10 * time.Second
	maxBody         = 1 << 20
	maxHeaders      = 32 << 10
	maxRedirects    = 3
	maxDownload     = 256 << 20
	downloadTimeout = 5 * time.Minute
)

var (
	ErrRequest      = errors.New("invalid outbound request")
	ErrResponseSize = errors.New("egress response body exceeded limit")
)

type BoundedRequest = outbound.BoundedRequest
type BoundedResponse = outbound.BoundedResponse
type Egress = outbound.Egress

type Client struct {
	lookup lookupIP
	dial   dialContext
	roots  *x509.CertPool
}

// New uses system trust roots and a resolver without search-suffix fallback.
func New() *Client {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &Client{lookup: resolver.LookupNetIP, dial: dialer.DialContext}
}

// Do revalidates every redirect and opens each connection to a validated address.
func (client *Client) Do(ctx context.Context, destination ApprovedDestination, input BoundedRequest) (BoundedResponse, error) {
	limit, timeout := int64(maxBody), callTimeout
	if input.Limit > maxBody {
		limit, timeout = input.Limit, downloadTimeout
	} else if input.Limit > 0 {
		limit = input.Limit
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := newRequest(ctx, destination, input)
	if err != nil {
		return BoundedResponse{}, errcode.New(errcode.REQ006, err)
	}
	defer request.Header.Del("Authorization")
	transport := client.approvedTransport(destination, false)
	httpClient := &http.Client{Transport: transport, CheckRedirect: redirectPolicy(destination)}
	if !input.FollowRedirects {
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return BoundedResponse{}, transportError(err)
	}
	defer func() { _ = response.Body.Close() }()
	return readResponse(response, limit)
}

func (client *Client) approvedTransport(destination ApprovedDestination, keepAlive bool) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// net/http supplies the port even when the HTTP authority omits it.
			return client.dialApproved(ctx, destination, network, address)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: client.roots},
		DisableKeepAlives: !keepAlive, DisableCompression: true,
		MaxResponseHeaderBytes: maxHeaders, TLSHandshakeTimeout: 4 * time.Second,
		ResponseHeaderTimeout: callTimeout,
	}
}

// RequestForSigning validates the request authority before building a signature.
func RequestForSigning(ctx context.Context, destination ApprovedDestination, input BoundedRequest) (*http.Request, error) {
	return newRequest(ctx, destination, input)
}

func newRequest(ctx context.Context, destination ApprovedDestination, input BoundedRequest) (*http.Request, error) {
	candidate, err := destination.ResolveURL(input.URL)
	if err != nil {
		return nil, err
	}
	if !validMethod(input.Method) || len(input.Body) > maxBody || !validHeaders(input.Header) ||
		input.Limit < 0 || input.Limit > maxDownload {
		return nil, ErrRequest
	}
	request, err := http.NewRequestWithContext(ctx, input.Method, candidate.String(), bytes.NewReader(input.Body))
	if err != nil {
		return nil, ErrRequest
	}
	request.Header = http.Header(input.Header).Clone()
	return request, nil
}

func validMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func validHeaders(headers http.Header) bool {
	n := 0
	for name, values := range headers {
		switch strings.ToLower(name) {
		case "host", "proxy-authorization", "proxy-connection", "connection", "upgrade",
			"trailer", "content-length", "transfer-encoding", "te", "referer", "expect":
			return false
		}
		for _, value := range values {
			n += len(name) + len(value) + 4
			if n > maxHeaders || strings.ContainsAny(value, "\r\n\x00") {
				return false
			}
		}
	}
	return true
}

func redirectPolicy(destination ApprovedDestination) func(*http.Request, []*http.Request) error {
	return func(request *http.Request, previous []*http.Request) error {
		if len(previous) > maxRedirects || (previous[0].Method != http.MethodGet && previous[0].Method != http.MethodHead) {
			return ErrDestination
		}
		candidate, err := destination.ResolveURL(request.URL.String())
		if err != nil {
			return err
		}
		request.URL = candidate
		request.Header.Del("Referer")
		return nil
	}
}

func transportError(err error) error {
	if errors.Is(err, ErrDestination) {
		return errcode.New(errcode.REQ006, ErrDestination)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return errcode.New(errcode.PROVIDER002, err)
}

func readResponse(response *http.Response, limit int64) (BoundedResponse, error) {
	if response.ContentLength > limit {
		return BoundedResponse{Status: response.StatusCode}, errcode.New(errcode.PROVIDER002, ErrResponseSize)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return BoundedResponse{}, transportError(err)
	}
	if int64(len(data)) > limit {
		return BoundedResponse{Status: response.StatusCode}, errcode.New(errcode.PROVIDER002, ErrResponseSize)
	}
	return BoundedResponse{Status: response.StatusCode, Header: response.Header, Body: data}, nil
}

var _ outbound.Egress = (*Client)(nil)
