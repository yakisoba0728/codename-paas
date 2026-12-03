// Package release downloads release files from an installation-selected HTTPS repository.
package release

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

var ErrDownload = errors.New("invalid release download")

type Client struct {
	scope *url.URL
	http  *http.Client
}

func New(repository string) (*Client, error) {
	origin, err := url.Parse(repository)
	if err != nil || !validURL(origin) || origin.RawQuery != "" || origin.ForceQuery {
		return nil, ErrDownload
	}
	origin.Path = strings.TrimSuffix(origin.Path, "/") + "/"
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		MaxResponseHeaderBytes: 32 << 10, DisableCompression: true, DisableKeepAlives: true,
	}
	return &Client{scope: origin, http: &http.Client{
		Transport: transport, Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func validURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.Opaque == "" && u.Fragment == "" && u.RawPath == "" && !strings.ContainsAny(u.Path, "\\%") &&
		(u.Path == "" || u.Path == path.Clean(u.Path) || (u.Path != "/" && u.Path == path.Clean(u.Path)+"/"))
}

func (c *Client) GetRelease(ctx context.Context, raw string, limit int64) (int, []byte, error) {
	u, err := url.Parse(raw)
	if err != nil || !validURL(u) || u.Host != c.scope.Host || !strings.HasPrefix(u.Path, c.scope.Path) ||
		u.RawQuery != "" || u.ForceQuery || limit <= 0 || limit > 256<<20 {
		return 0, nil, ErrDownload
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, ErrDownload
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, ErrDownload
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil, nil
	}
	if response.ContentLength > limit {
		return 0, nil, ErrDownload
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return 0, nil, ErrDownload
	}
	return response.StatusCode, data, nil
}
