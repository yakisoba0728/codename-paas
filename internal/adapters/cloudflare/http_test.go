package cloudflare_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const canary = "fixture-secret-CANARY"

type exchange struct {
	method, path string
	status       int
	response     any
	check        func(*http.Request)
}

type localEgress struct{ server *httptest.Server }

func (l localEgress) Do(ctx context.Context, _ egress.ApprovedDestination, input egress.BoundedRequest) (egress.BoundedResponse, error) {
	if !input.DisableRedirects {
		return egress.BoundedResponse{}, errors.New("provider request must disable redirects")
	}
	target, err := url.Parse(input.URL)
	if err != nil || target.Host != "api.cloudflare.com" {
		return egress.BoundedResponse{}, errors.New("unexpected fixture destination")
	}
	req, err := http.NewRequestWithContext(ctx, input.Method, l.server.URL+target.RequestURI(), bytes.NewReader(input.Body))
	if err != nil {
		return egress.BoundedResponse{}, err
	}
	req.Header = http.Header(input.Header).Clone()
	resp, err := l.server.Client().Do(req)
	if err != nil {
		return egress.BoundedResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return egress.BoundedResponse{Status: resp.StatusCode, Header: resp.Header, Body: body}, err
}

func replay(t *testing.T, steps []exchange) localEgress {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1)) - 1
		if index >= len(steps) {
			t.Error("unexpected request after fixture")
			http.Error(w, "", 500)
			return
		}
		step := steps[index]
		if step.method != r.Method || step.path != r.URL.RequestURI() {
			t.Errorf("fixture step %d expected %s %s, got %s %s", index, step.method, step.path, r.Method, r.URL.RequestURI())
			http.Error(w, "", 500)
			return
		}
		if step.check != nil {
			step.check(r)
		}
		w.Header().Set("Content-Type", "application/json")
		if step.status == 429 {
			w.Header().Set("Retry-After", "4")
		}
		w.WriteHeader(step.status)
		if step.status == 204 {
			return
		}
		if err := json.NewEncoder(w).Encode(step.response); err != nil {
			t.Error("could not write fixture response")
		}
	}))
	t.Cleanup(func() {
		server.Close()
		if int(requests.Load()) != len(steps) {
			t.Errorf("fixture served %d requests, expected %d", requests.Load(), len(steps))
		}
	})
	return localEgress{server: server}
}

func readJSON(t *testing.T, r *http.Request, output any) {
	t.Helper()
	if err := json.NewDecoder(r.Body).Decode(output); err != nil {
		t.Error("could not decode fixture request")
	}
}

func syntheticSecret(t *testing.T, value string) secretvalue.Value {
	t.Helper()
	secret := secretvalue.New([]byte(value))
	t.Cleanup(secret.Destroy)
	return secret
}

func checkStatus(t *testing.T, err error, status int, retryable, unknown bool) {
	t.Helper()
	var failure interface {
		Status() int
		Retryable() bool
		OutcomeUnknown() bool
		RetryAfter() time.Duration
	}
	if !errors.As(err, &failure) || failure.Status() != status || failure.Retryable() != retryable ||
		failure.OutcomeUnknown() != unknown || (status == 429 && failure.RetryAfter() != 4*time.Second) {
		t.Fatalf("unexpected provider classification: %v", err)
	}
}

func checkCanary(t *testing.T, values ...any) {
	t.Helper()
	var log bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	for _, value := range values {
		logger.Info("fixture", "value", value)
		if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), canary) {
			t.Fatal("provider value exposed the secret canary")
		}
	}
	if strings.Contains(log.String(), canary) {
		t.Fatal("structured log exposed the secret canary")
	}
}

var (
	account      = ports.ProviderAccountRef{1}
	installation = ports.ID{2}
	zone         = ports.ZoneRef{3}
	group        = ports.PlacementGroupRef{4}
)
