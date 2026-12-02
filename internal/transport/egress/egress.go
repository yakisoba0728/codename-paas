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
)

const (
	callTimeout  = 10 * time.Second
	maxBody      = 1 << 20
	maxHeaders   = 32 << 10
	maxRedirects = 3
)

var (
	ErrRequest      = errors.New("invalid outbound request")
	ErrResponseSize = errors.New("egress response body exceeded limit")
)

// BoundedRequest is a single request inside an approved destination.
type BoundedRequest struct {
	Method           string
	URL              string
	Header           http.Header
	Body             []byte
	DisableRedirects bool
}

// BoundedResponse holds a fully read response within the configured limits.
type BoundedResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

// Egress is the shared bounded outbound HTTP port.
type Egress interface {
	Do(context.Context, ApprovedDestination, BoundedRequest) (BoundedResponse, error)
}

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
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	request, err := newRequest(ctx, destination, input)
	if err != nil {
		return BoundedResponse{}, errcode.New(errcode.REQ006, err)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The request URL is canonical, but IPv6 address punctuation is handled by net/http.
			return client.dialApproved(ctx, destination, network, address)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: client.roots},
		DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: maxHeaders, TLSHandshakeTimeout: 4 * time.Second,
		ResponseHeaderTimeout: callTimeout,
	}
	httpClient := &http.Client{Transport: transport, CheckRedirect: destination.redirect}
	if input.DisableRedirects {
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return BoundedResponse{}, transportError(err)
	}
	defer func() { _ = response.Body.Close() }()
	return readResponse(response)
}

func newRequest(ctx context.Context, destination ApprovedDestination, input BoundedRequest) (*http.Request, error) {
	candidate, err := parseURL(input.URL)
	if err != nil {
		return nil, err
	}
	if err := destination.check(candidate); err != nil {
		return nil, err
	}
	if !validMethod(input.Method) || len(input.Body) > maxBody || !validHeaders(input.Header) {
		return nil, ErrRequest
	}
	candidate.Host = destination.address()
	request, err := http.NewRequestWithContext(ctx, input.Method, candidate.String(), bytes.NewReader(input.Body))
	if err != nil {
		return nil, ErrRequest
	}
	request.Header = input.Header.Clone()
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

func (destination ApprovedDestination) redirect(request *http.Request, previous []*http.Request) error {
	if len(previous) > maxRedirects || (previous[0].Method != http.MethodGet && previous[0].Method != http.MethodHead) {
		return ErrDestination
	}
	candidate, err := parseURL(request.URL.String())
	if err != nil {
		return err
	}
	if err := destination.check(candidate); err != nil {
		return err
	}
	candidate.Host = destination.address()
	request.URL = candidate
	request.Header.Del("Referer")
	return nil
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

func readResponse(response *http.Response) (BoundedResponse, error) {
	if response.ContentLength > maxBody {
		return BoundedResponse{}, errcode.New(errcode.PROVIDER002, ErrResponseSize)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return BoundedResponse{}, transportError(err)
	}
	if len(data) > maxBody {
		return BoundedResponse{}, errcode.New(errcode.PROVIDER002, ErrResponseSize)
	}
	return BoundedResponse{Status: response.StatusCode, Header: response.Header, Body: data}, nil
}
