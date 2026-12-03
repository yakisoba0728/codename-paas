package rest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/retry"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

const RequestIDHeader = "X-Request-ID"

type requestIDKey struct{}

func WithRequestID(ctx context.Context, requestID work.ID) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

type managementClient struct {
	transport    *http.Transport
	scheme, host string
	options      Options
}

func (client *managementClient) Do(input *http.Request) (*http.Response, error) {
	if input.URL.Scheme != client.scheme || !strings.EqualFold(input.URL.Host, client.host) ||
		input.URL.User != nil || input.URL.Opaque != "" ||
		input.Host != "" && !strings.EqualFold(input.Host, client.host) {
		if input.Body != nil {
			_ = input.Body.Close()
		}
		return nil, ErrOrigin
	}
	ctx := input.Context()
	request := input.Clone(ctx)
	request.URL = &url.URL{
		Scheme: client.scheme, Host: client.host, Path: input.URL.Path, RawPath: input.URL.RawPath,
		ForceQuery: input.URL.ForceQuery, RawQuery: input.URL.RawQuery,
	}
	request.Header.Del("Authorization")
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Cookie")
	if err := client.authorize(request); err != nil {
		if request.Body != nil {
			_ = request.Body.Close()
		}
		return nil, err
	}
	response, err := client.send(ctx, request)
	if response != nil {
		response.Request = &http.Request{Method: input.Method, URL: input.URL, Host: input.Host}
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrConnection
	}
	return response, nil
}

func (client *managementClient) authorize(request *http.Request) error {
	if client.options.Accept != "" {
		request.Header.Set("Accept", client.options.Accept)
	}
	if client.options.Language != "" && request.Header.Get("Accept-Language") == "" {
		request.Header.Set("Accept-Language", client.options.Language)
	}
	err := client.options.Credential.Reveal(func(value []byte) error {
		request.Header.Set("Authorization", "Bearer "+string(value))
		return nil
	})
	if err != nil && client.options.Credential != (secretvalue.Value{}) {
		return ErrCredential
	}
	requestID, _ := request.Context().Value(requestIDKey{}).(work.ID)
	if requestID == (work.ID{}) {
		requestID, _ = work.ParseID(request.Header.Get(RequestIDHeader))
	}
	if requestID == (work.ID{}) || request.Header.Get("Authorization") == "Bearer "+requestID.String() {
		requestID, _ = (id.Random{}).New()
	}
	request.Header.Set(RequestIDHeader, requestID.String())
	return nil
}

func (client *managementClient) send(ctx context.Context, request *http.Request) (*http.Response, error) {
	started := time.Now()
	response, err := client.transport.RoundTrip(request)
	if !retryable(request, response, err) {
		return response, err
	}
	policy := retry.Policy{Attempts: 2, Initial: 100 * time.Millisecond, Maximum: 100 * time.Millisecond, Budget: 2 * time.Second}
	var after time.Duration
	if response != nil {
		var ok bool
		after, ok = retryAfter(response.Header.Get("Retry-After"))
		if !ok {
			return response, err
		}
	}
	if policy.Wait(ctx, clock.Real{}, started, 1, after) != nil {
		return response, err
	}
	if response != nil {
		_ = response.Body.Close()
	}
	return client.transport.RoundTrip(request.Clone(ctx))
}

func retryable(request *http.Request, response *http.Response, err error) bool {
	if request.Method != http.MethodGet && request.Method != http.MethodHead ||
		request.Body != nil && request.Body != http.NoBody {
		return false
	}
	if err != nil {
		var network net.Error
		return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) ||
			errors.As(err, &network) && network.Timeout()
	}
	switch response.StatusCode {
	case http.StatusTooManyRequests:
		return response.Header.Get("Retry-After") != ""
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func retryAfter(value string) (time.Duration, bool) {
	if value == "" {
		return 0, true
	}
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second, true
	}
	date, err := http.ParseTime(value)
	return max(time.Until(date), 0), err == nil
}
