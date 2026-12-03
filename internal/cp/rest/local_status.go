package rest

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// ReadLocalStatus uses the same Unix-only HTTP route as local onboarding.
func ReadLocalStatus(parent context.Context, socket string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return cpipc.DialLocalOperator(ctx, socket)
		},
		DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix.invalid/api/v1/bootstrap/status", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := transport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	const maximum = 64 << 10
	data, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || response.StatusCode != http.StatusOK || len(data) > maximum || !json.Valid(data) {
		return nil, errcode.PLATFORM002
	}
	return data, nil
}
