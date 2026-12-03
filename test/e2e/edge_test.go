//go:build linux && e2e && integration

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/traefik"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	httpprobe "github.com/codename-dev/codename/internal/transport/egress/probe"
)

const routeHost = "edge.e2e.example.test"

type routeAction struct{ intent runtime.RouteIntent }

func (a routeAction) RouteIntent() runtime.RouteIntent { return a.intent }
func (a routeAction) Resource() runtime.ResourceRef    { return a.intent.Resource }
func (routeAction) Kind() work.ActionKind              { return work.ActionApplyRoute }

type routeCommand struct {
	Generation work.Generation
	Backends   []string
}

type routeResult struct {
	Generation work.Generation `json:"generation"`
	Applied    time.Time       `json:"applied"`
	Observed   time.Time       `json:"observed"`
	Revision   string          `json:"revision"`
	PublishAge float64         `json:"publish_age_s"`
	Rejected   bool            `json:"rejected,omitempty"`
	Error      string          `json:"error,omitempty"`
}

func TestServeEdge(t *testing.T) {
	ctx := fixtureContext(t)
	client := probeClient(t)
	pem, err := os.ReadFile(filepath.Join(fixtureDir(t), "cert.pem"))
	require(t, err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid fixture certificate")
	}
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: routeHost}
	address := os.Getenv("CN_E2E_EDGE")
	management, err := netip.ParseAddrPort(os.Getenv("CN_E2E_EDGE_ADMIN"))
	require(t, err)
	probe := func(ctx context.Context, host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
		return probeRoute(ctx, client, address, management, host)
	}
	healthLog, err := os.Create(filepath.Join(fixtureDir(t), "health.jsonl"))
	require(t, err)
	t.Cleanup(func() { require(t, healthLog.Close()) })
	renderer, err := traefik.New(ctx, fixtureDir(t), probe, traefik.Options{
		EntryPoint: "web", ProbeTimeout: 4 * time.Second, BackendProbe: recordFailedHealth(healthLog),
	})
	require(t, err)
	t.Cleanup(func() { require(t, renderer.Close()) })

	var last runtime.LastKnownRoute
	fmt.Println("ready")
	readCommands(t, func(raw []byte) any {
		var command routeCommand
		require(t, json.Unmarshal(raw, &command))
		result, err := changeRoute(ctx, renderer, &last, command)
		if err != nil {
			result.Error = err.Error()
			result.Rejected = errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, traefik.ErrRollback)
			return result
		}
		response, err := probe(ctx, routeHost)
		require(t, err)
		result.Revision = response.Revision
		result.PublishAge = time.Since(result.Applied).Seconds()
		return result
	})
}

func recordFailedHealth(log *os.File) traefik.BackendProbe {
	return func(ctx context.Context, endpoint runtime.ApprovedEndpoint, path string) (int, error) {
		host, err := netip.ParseAddr(endpoint.Host)
		if err != nil {
			return 0, err
		}
		status, err := httpprobe.PrivateHTTP(ctx, netip.AddrPortFrom(host, endpoint.Port), path)
		if err != nil || status < 200 || status >= 400 {
			_, writeErr := fmt.Fprintf(log, "{\"host\":%q,\"wall_ns\":%d,\"status\":%d}\n",
				endpoint.Host, time.Now().UnixNano(), status)
			err = errors.Join(err, writeErr)
		}
		return status, err
	}
}

// probeRoute requests the host through the edge and, like the agent, reads the served route revision from the
// edge's loopback Traefik API, because the edge no longer names the revision in a response header.
func probeRoute(ctx context.Context, client *http.Client, address string, management netip.AddrPort,
	host runtime.ApprovedHostname) (traefik.ProbeResponse, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/", nil)
	if err != nil {
		return traefik.ProbeResponse{}, err
	}
	request.Host = string(host)
	response, err := client.Do(request)
	if err != nil {
		return traefik.ProbeResponse{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, 4096)); err != nil {
		return traefik.ProbeResponse{}, err
	}
	revision, err := httpprobe.LocalTraefikRevision(ctx, management, string(host))
	return traefik.ProbeResponse{StatusCode: response.StatusCode, Revision: revision}, err
}

func changeRoute(ctx context.Context, renderer *traefik.Renderer, last *runtime.LastKnownRoute, command routeCommand) (routeResult, error) {
	ref := work.ResourceRef{ID: work.ID{6}, Generation: command.Generation, Fence: work.ResourceFence(command.Generation)}
	intent := runtime.RouteIntent{Resource: ref, Hostname: routeHost}
	for _, address := range command.Backends {
		intent.Backends = append(intent.Backends, runtime.ApprovedEndpoint{Host: address, Port: 8080, Health: runtime.BackendHealth{Kind: runtime.ProbeHTTP, Path: "/ready"}})
	}
	key := work.WorkKey{InstallationID: work.ID{1}, OrganizationID: work.ID{2}, OperationID: work.ID{3}, TargetID: work.ID{4}}
	target := work.TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: work.ID{5}}
	envelope, err := runtime.BindVerifiedEnvelope(key, target, routeAction{intent}, work.Digest{1})
	if err != nil {
		return routeResult{}, err
	}
	prepared, err := renderer.Prepare(ctx, *last, intent)
	if err != nil {
		return routeResult{}, err
	}
	receipt, err := renderer.Apply(ctx, envelope, prepared)
	result := routeResult{Generation: receipt.Resource.Generation, Applied: receipt.AppliedAt}
	if err != nil {
		return result, err
	}
	observation, err := renderer.Observe(ctx, ref)
	if err != nil {
		return result, err
	}
	result.Observed = observation.ReadyAt
	*last = runtime.LastKnownRoute(prepared)
	return result, nil
}
