package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const baseURL = "https://api.tailscale.com/api/v2"
const serverTag = "tag:codename-server"

type Scope struct {
	Account  ports.ProviderAccountRef
	Tailnet  string
	ClientID string
}

type Client struct {
	outbound egress.Egress
	scope    Scope
	secret   secretvalue.Value
}

var _ ports.TailnetProvider = (*Client)(nil)

func New(outbound egress.Egress, scope Scope, clientSecret secretvalue.Value) (*Client, error) {
	name, err := validate.DNSName(scope.Tailnet)
	if outbound == nil || scope.Account == (ports.ProviderAccountRef{}) || err != nil || name != scope.Tailnet ||
		scope.Tailnet == "-" || !identifier(scope.ClientID) {
		return nil, errcode.REQ006
	}
	return &Client{outbound: outbound, scope: scope, secret: clientSecret}, nil
}

func (c *Client) AccountRef() ports.ProviderAccountRef { return c.scope.Account }

func identifier(id string) bool {
	return len(id) > 0 && len(id) <= 128 && strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == ""
}

type Failure struct {
	status     int
	retryAfter time.Duration
	unknown    bool
	code       errcode.Code
}

func (e *Failure) Error() string             { return e.code.Error() }
func (e *Failure) Unwrap() error             { return e.code }
func (e *Failure) Status() int               { return e.status }
func (e *Failure) RetryAfter() time.Duration { return e.retryAfter }
func (e *Failure) OutcomeUnknown() bool      { return e.unknown }
func (e *Failure) Retryable() bool {
	return !e.unknown && (e.status == 429 || e.status >= 500 || (e.status == 0 && e.code == errcode.PROVIDER002))
}

func (c *Client) exchange(ctx context.Context, scope string) (secretvalue.Value, error) {
	var result struct {
		Token json.RawMessage `json:"access_token"`
		Type  string          `json:"token_type"`
		Scope string          `json:"scope"`
	}
	defer func() { clear(result.Token) }()
	err := c.secret.Reveal(func(secret []byte) error {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.scope.ClientID},
			"scope": {scope}, "tags": {serverTag}}
		body := append([]byte(form.Encode()+"&client_secret="), url.QueryEscape(string(secret))...)
		defer clear(body)
		return c.call(ctx, "POST", "/oauth/token", "application/x-www-form-urlencoded", "", body, &result)
	})
	if errors.Is(err, secretvalue.ErrUnavailable) {
		return secretvalue.Value{}, errcode.PROVIDER001
	}
	if err != nil {
		return secretvalue.Value{}, err
	}
	if !strings.EqualFold(result.Type, "bearer") || (result.Scope != "" && result.Scope != scope) {
		return secretvalue.Value{}, errcode.PROVIDER001
	}
	return jsonSecret(result.Token)
}

func jsonSecret(raw []byte) (secretvalue.Value, error) {
	raw, ok := bytes.CutPrefix(raw, []byte{'"'})
	if !ok || len(raw) < 2 || raw[len(raw)-1] != '"' || bytes.ContainsAny(raw[:len(raw)-1], "\\\" \r\n\t") {
		return secretvalue.Value{}, errcode.SECRET001
	}
	return secretvalue.New(raw[:len(raw)-1]), nil
}

func (c *Client) call(ctx context.Context, method, path, contentType, authorization string, body []byte, result any) error {
	destination, err := egress.ApproveDestination(baseURL + strings.SplitN(path, "?", 2)[0])
	if err != nil {
		return errcode.REQ006
	}
	headers := map[string][]string{"Content-Type": {contentType}}
	if authorization != "" {
		headers["Authorization"] = []string{authorization}
	}
	response, err := c.outbound.Do(ctx, destination, egress.BoundedRequest{
		Method: method, URL: baseURL + path, Header: headers, Body: body,
	})
	defer clear(response.Body)
	write := method != "GET" && path != "/oauth/token"
	if err != nil {
		if errors.Is(err, errcode.REQ006) {
			return errcode.REQ006
		}
		return &Failure{code: errcode.PROVIDER002, unknown: write}
	}
	if response.Status < 200 || response.Status >= 300 {
		code := errcode.PROVIDER002
		if response.Status == 401 || response.Status == 403 || (path == "/oauth/token" && response.Status == 400) {
			code = errcode.PROVIDER001
		}
		return &Failure{status: response.Status, retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("Retry-After")),
			unknown: write && (response.Status >= 500 || response.Status == 408), code: code}
	}
	if result != nil && (bytes.Equal(bytes.TrimSpace(response.Body), []byte("null")) ||
		json.Unmarshal(response.Body, result) != nil) {
		return &Failure{status: response.Status, unknown: write, code: errcode.PROVIDER002}
	}
	return nil
}

func retryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 33); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := time.Parse(time.RFC1123, value); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

func (c *Client) authorized(ctx context.Context, token secretvalue.Value, method, path string, input []byte, result any) error {
	return token.Reveal(func(raw []byte) error {
		return c.call(ctx, method, path, "application/json", "Bearer "+string(raw), input, result)
	})
}

func (c *Client) keysPath() string { return "/tailnet/" + c.scope.Tailnet + "/keys" }

func (c *Client) CheckAccess(ctx context.Context, account ports.ProviderAccountRef, tags ports.TagSet) (ports.ScopeReport, error) {
	report := ports.ScopeReport{Account: account}
	if account != c.scope.Account || !approvedTags(tags) {
		return report, errcode.PROVIDER001
	}
	token, _, err := c.joinAccess(ctx)
	if err != nil {
		return report, err
	}
	token.Destroy()
	report.Verified = true
	return report, nil
}

type listedKey struct {
	ID string `json:"id"`
}

func (c *Client) joinAccess(ctx context.Context) (secretvalue.Value, []listedKey, error) {
	token, err := c.exchange(ctx, "auth_keys")
	if err != nil {
		return secretvalue.Value{}, nil, err
	}
	// OAuth grants the requested scope and tag; listing keys binds it to this tailnet.
	var access struct {
		Keys []listedKey `json:"keys"`
	}
	if err := c.authorized(ctx, token, "GET", c.keysPath(), nil, &access); err != nil {
		token.Destroy()
		return secretvalue.Value{}, nil, err
	}
	if access.Keys == nil {
		token.Destroy()
		return secretvalue.Value{}, nil, errcode.PROVIDER001
	}
	return token, access.Keys, nil
}

func approvedTags(tags []string) bool { return len(tags) == 1 && tags[0] == serverTag }

func isStatus(err error, status int) bool {
	var failure *Failure
	return errors.As(err, &failure) && failure.Status() == status
}
