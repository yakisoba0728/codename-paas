//go:build integration

package kubernetes_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/apimachinery/pkg/util/wait"
)

const portForwardRecoveryTimeout = 2 * time.Second

// do reports a confirmed local port-forward interruption separately from the HTTP result.
func (p httpsProbe) do(request *http.Request) (*http.Response, error, error) {
	if p.forwardState == "" {
		response, err := p.client.Do(request)
		return response, nil, err
	}
	before, err := forwardGeneration(p.forwardState)
	if err != nil {
		return nil, nil, err
	}
	response, err := p.client.Do(request)
	if !localForwardRefused(request, err) {
		return response, nil, err
	}

	refused := err
	started := time.Now()
	var after int
	err = wait.PollUntilContextTimeout(request.Context(), 20*time.Millisecond, portForwardRecoveryTimeout, true, func(_ context.Context) (bool, error) {
		var readErr error
		after, readErr = forwardGeneration(p.forwardState)
		return after > before, readErr
	})
	if err != nil {
		return nil, nil, fmt.Errorf("local connection refused without a confirmed port-forward restart: %w", errors.Join(refused, err))
	}
	interruption := fmt.Errorf("fixture port-forward restarted from generation %d to %d after a refused dial (wait %s): %w",
		before, after, time.Since(started).Round(time.Millisecond), refused)
	response, err = p.client.Do(request)
	return response, interruption, err
}

func localForwardRefused(request *http.Request, err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial" && utilnet.IsConnectionRefused(op) &&
		op.Addr != nil && op.Addr.String() == request.URL.Host && request.URL.Hostname() == "127.0.0.1"
}

func forwardGeneration(path string) (int, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return 0, fmt.Errorf("open port-forward ready directory: %w", err)
	}
	data, err := root.ReadFile(filepath.Base(path))
	if err := errors.Join(err, root.Close()); err != nil {
		return 0, fmt.Errorf("read port-forward ready state: %w", err)
	}
	generation, _, _ := strings.Cut(string(data), " ")
	return strconv.Atoi(generation)
}

type forwardTestTransport func(*http.Request) (*http.Response, error)

func (transport forwardTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestRolloutSampleAfterPortForwardRestart(t *testing.T) {
	endpoint, port, refused := refusedForwardProbe(t)
	for _, tc := range []struct {
		name          string
		firstError    error
		restart       bool
		replayStatus  int
		wantAttempts  int
		wantSampleErr bool
	}{
		{name: "successful replay", firstError: refused, restart: true, replayStatus: http.StatusOK, wantAttempts: 2},
		{name: "failed replay", firstError: refused, restart: true, replayStatus: http.StatusServiceUnavailable, wantAttempts: 2, wantSampleErr: true},
		{name: "upstream error", firstError: io.ErrUnexpectedEOF, restart: true, wantAttempts: 1, wantSampleErr: true},
		{name: "unconfirmed restart", firstError: refused, wantAttempts: 1, wantSampleErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "forward-ready")
			check(t, os.WriteFile(state, []byte("0 "+port+"\n"), 0o600))
			attempts := 0
			transport := forwardTestTransport(func(request *http.Request) (*http.Response, error) {
				attempts++
				checkForwardProbeRequest(t, request, endpoint)
				if attempts == 1 {
					if tc.restart {
						check(t, os.WriteFile(state, []byte("1 "+port+"\n"), 0o600))
					}
					return nil, tc.firstError
				}
				return &http.Response{
					StatusCode: tc.replayStatus,
					Status:     http.StatusText(tc.replayStatus),
					Body:       io.NopCloser(strings.NewReader("Hostname: expected-instance\n")),
				}, nil
			})

			sample := sampleRequest(t.Context(), httpsProbe{client: &http.Client{Transport: transport}, endpoint: endpoint, forwardState: state})
			if (sample.err != nil) != tc.wantSampleErr || (sample.forwardInterruption != nil) != (tc.wantAttempts == 2) ||
				attempts != tc.wantAttempts {
				t.Fatalf("probe attempts=%d, harness error=%v, sample error=%v", attempts, sample.forwardInterruption, sample.err)
			}
			if !tc.wantSampleErr && sample.reply.instance != "expected-instance" {
				t.Fatalf("replayed response lost its instance identity: %+v", sample.reply)
			}
		})
	}
}

func refusedForwardProbe(t *testing.T) (endpoint, port string, refused error) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	check(t, err)
	endpoint = "https://" + listener.Addr().String() + "/"
	check(t, listener.Close())
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
	check(t, err)
	client := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
	defer client.CloseIdleConnections()
	response, refused := client.Do(request)
	if refused == nil {
		_ = response.Body.Close()
		t.Fatal("the closed loopback listener accepted a connection")
	}
	if !localForwardRefused(request, refused) {
		t.Fatalf("expected a refused loopback dial, got %v", refused)
	}
	return endpoint, request.URL.Port(), refused
}

func checkForwardProbeRequest(t *testing.T, request *http.Request, endpoint string) {
	t.Helper()
	if request.Method != http.MethodGet || request.Host != hostname || request.URL.String() != endpoint {
		t.Fatalf("unexpected probe request: %s %s %s", request.Method, request.Host, request.URL)
	}
}
