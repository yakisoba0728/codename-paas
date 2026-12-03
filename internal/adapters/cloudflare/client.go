package cloudflare

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const baseURL = "https://api.cloudflare.com/client/v4"

type Scope struct {
	InstallationID ports.ID
	Account        ports.ProviderAccountRef
	Zone           ports.ZoneRef
	AccountID      string
	ZoneID         string
	UserToken      bool
}

type Client struct {
	outbound egress.Egress
	token    secretvalue.Value
	scope    Scope
}

func New(outbound egress.Egress, scope Scope, token secretvalue.Value) (*Client, error) {
	if outbound == nil || scope.InstallationID == (ports.ID{}) || scope.Account == (ports.ProviderAccountRef{}) || !hexID(scope.AccountID) ||
		(scope.ZoneID == "") != (scope.Zone == (ports.ZoneRef{})) || (scope.ZoneID != "" && !hexID(scope.ZoneID)) {
		return nil, errcode.REQ006
	}
	return &Client{outbound: outbound, scope: scope, token: token}, nil
}

func (c *Client) AccountRef() ports.ProviderAccountRef { return c.scope.Account }

func hexID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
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
	return e.status == 429 || e.status >= 500 || (e.status == 0 && e.code == errcode.PROVIDER002)
}

func (c *Client) call(ctx context.Context, method, path string, input []byte, result any) error {
	target := baseURL + path
	destination, err := egress.ApproveDestination(baseURL + strings.SplitN(path, "?", 2)[0])
	if err != nil {
		return errcode.REQ006
	}
	err = c.token.Reveal(func(token []byte) error {
		request := egress.BoundedRequest{
			Method: method, URL: target, Body: input,
			Header: map[string][]string{"Authorization": {"Bearer " + string(token)}, "Content-Type": {"application/json"}},
		}
		response, err := c.outbound.Do(ctx, destination, request)
		defer clear(response.Body)
		if err != nil {
			if errors.Is(err, errcode.REQ006) {
				return errcode.REQ006
			}
			return &Failure{code: errcode.PROVIDER002, unknown: method != "GET"}
		}
		if err := responseFailure(method, response); err != nil {
			return err
		}
		return decodeEnvelope(method, response, result)
	})
	if errors.Is(err, secretvalue.ErrUnavailable) {
		return errcode.PROVIDER001
	}
	return err
}

func responseFailure(method string, response egress.BoundedResponse) error {
	if response.Status >= 200 && response.Status < 300 {
		return nil
	}
	code := errcode.PROVIDER002
	if response.Status == 401 || response.Status == 403 {
		code = errcode.PROVIDER001
	}
	return &Failure{status: response.Status, retryAfter: retryAfter(textproto.MIMEHeader(response.Header).Get("Retry-After")),
		unknown: method != "GET" && (response.Status >= 500 || response.Status == 408), code: code}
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

func decodeEnvelope(method string, response egress.BoundedResponse, result any) error {
	var envelope struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	defer func() { clear(envelope.Result) }()
	bad := &Failure{status: response.Status, code: errcode.PROVIDER002, unknown: method != "GET"}
	if json.Unmarshal(response.Body, &envelope) != nil || !envelope.Success {
		return bad
	}
	if result != nil && (len(envelope.Result) == 0 || bytes.Equal(envelope.Result, []byte("null")) ||
		json.Unmarshal(envelope.Result, result) != nil) {
		return bad
	}
	return nil
}

func unknown(err error) bool {
	var failure *Failure
	return errors.As(err, &failure) && failure.OutcomeUnknown()
}

func notFound(err error) bool {
	var failure *Failure
	return errors.As(err, &failure) && failure.Status() == 404
}

func (c *Client) accountPath() string { return "/accounts/" + c.scope.AccountID }
func (c *Client) zonePath() string    { return "/zones/" + c.scope.ZoneID }

func query(path string, parameters url.Values) string { return path + "?" + parameters.Encode() }
