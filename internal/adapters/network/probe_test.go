package network

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestManagementAndDataEvidenceAreIndependent(t *testing.T) {
	linkErr := errors.New("connection refused")
	endpoint := netip.MustParseAddrPort("10.2.0.1:8080")
	now := time.Now().UTC()
	for _, tc := range []struct {
		name    string
		session ManagementSession
		linkErr error
		live    bool
	}{
		{"healthy", ManagementSession{true, now, now.Add(time.Minute)}, nil, true},
		{"stale management, reachable data", ManagementSession{true, now.Add(-time.Minute), now}, nil, false},
		{"live management, unreachable data", ManagementSession{true, now, now.Add(time.Minute)}, linkErr, true},
		{"disconnected management, reachable data", ManagementSession{false, now, now.Add(time.Minute)}, nil, false},
		{"future heartbeat", ManagementSession{true, now.Add(time.Second), now.Add(time.Minute)}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New(func(ctx context.Context, got netip.AddrPort) error {
				if _, ok := ctx.Deadline(); !ok || got != endpoint {
					t.Fatalf("unbounded or wrong destination: %v", got)
				}
				return tc.linkErr
			}, unusedHTTPS)
			if err != nil {
				t.Fatal(err)
			}
			data, err := p.ProbePrivate(t.Context(), runtime.ApprovedEndpoint{Host: endpoint.Addr().String(), Port: endpoint.Port()})
			management := ObserveManagement(tc.session, now)
			if !errors.Is(err, tc.linkErr) || data.Reachable != (tc.linkErr == nil) || data.CheckedAt.IsZero() {
				t.Fatalf("data evidence=%+v, error=%v", data, err)
			}
			if management.Connected != tc.live || management.LastSeen != tc.session.LastSeen {
				t.Fatalf("management evidence=%+v", management)
			}
		})
	}
}

func TestPrivateProbeRejectsUnpinnableAddresses(t *testing.T) {
	p, err := New(func(context.Context, netip.AddrPort) error {
		t.Fatal("unexpected connection")
		return nil
	}, unusedHTTPS)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []runtime.ApprovedEndpoint{
		{Host: "unknown.test", Port: 80}, {Host: "8.8.8.8", Port: 80}, {Host: "169.254.169.254", Port: 80},
		{Host: "100.100.100.200", Port: 80}, {Host: "::ffff:10.2.0.1", Port: 80}, {Host: "fd00::1%host", Port: 80},
		{Host: "127.0.0.1", Port: 80}, {Host: "10.2.0.1", Port: 0},
	} {
		result, err := p.ProbePrivate(t.Context(), endpoint)
		if !errors.Is(err, ErrProbe) || result != (runtime.Connectivity{}) {
			t.Errorf("endpoint=%+v, result=%+v, error=%v", endpoint, result, err)
		}
	}
}

func TestPublicProbeRequiresTLSAndExpectedService(t *testing.T) {
	wanted := runtime.ExpectedService{
		Resource: runtime.ResourceRef{ID: runtime.ID{1}, Generation: 3, Fence: 7}, Path: "/health",
	}
	transportResult := runtime.PublicProbe{
		Connectivity: runtime.Connectivity{Reachable: true},
		TLSValid:     true,
		StatusCode:   200,
	}
	p, err := New(unusedTCP, func(ctx context.Context, host runtime.ApprovedHostname, service runtime.ExpectedService) (runtime.PublicProbe, error) {
		if _, ok := ctx.Deadline(); !ok || host != "app.example.test" || service != wanted {
			t.Fatalf("wrong public probe arguments: %v, %+v", host, service)
		}
		return transportResult, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.ProbePublic(t.Context(), "app.example.test", wanted)
	if err != nil || !result.Reachable || !result.TLSValid || result.CheckedAt.IsZero() {
		t.Fatalf("public evidence=%+v, error=%v", result, err)
	}
	transportResult.StatusCode = 404
	if _, err := p.ProbePublic(t.Context(), "app.example.test", wanted); err != nil {
		t.Fatalf("expected service returned a non-5xx status: %v", err)
	}
	transportResult.StatusCode = 500
	if _, err := p.ProbePublic(t.Context(), "app.example.test", wanted); !errors.Is(err, ErrProbe) {
		t.Fatalf("5xx accepted: %v", err)
	}
	transportResult.StatusCode = 200
	transportResult.TLSValid = false
	if _, err := p.ProbePublic(t.Context(), "app.example.test", wanted); !errors.Is(err, ErrProbe) {
		t.Fatalf("unverified TLS accepted: %v", err)
	}
	for _, host := range []runtime.ApprovedHostname{"8.8.8.8", "bad.host:443", "bad.host/path", "one-label", "bad..host"} {
		if _, err := p.ProbePublic(t.Context(), host, wanted); !errors.Is(err, ErrProbe) {
			t.Errorf("invalid hostname %q accepted: %v", host, err)
		}
	}
	wanted.Path = "//another.example.test/path"
	if _, err := p.ProbePublic(t.Context(), "app.example.test", wanted); !errors.Is(err, ErrProbe) {
		t.Fatalf("alternate request authority accepted: %v", err)
	}
}

func unusedHTTPS(context.Context, runtime.ApprovedHostname, runtime.ExpectedService) (runtime.PublicProbe, error) {
	return runtime.PublicProbe{}, errors.New("unexpected HTTPS probe")
}

func unusedTCP(context.Context, netip.AddrPort) error {
	return errors.New("unexpected TCP probe")
}

func TestPublicProbeRejectsOtherRevision(t *testing.T) {
	wanted := runtime.ExpectedService{
		Resource: runtime.ResourceRef{ID: runtime.ID{1}, Generation: 1, Fence: 1},
		Path:     "/", Revision: runtime.ID{2},
	}
	p, err := New(unusedTCP, func(context.Context, runtime.ApprovedHostname, runtime.ExpectedService) (runtime.PublicProbe, error) {
		return runtime.PublicProbe{
			Connectivity: runtime.Connectivity{Reachable: true},
			TLSValid:     true, StatusCode: 200, Revision: runtime.ID{3},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ProbePublic(t.Context(), "app.example.test", wanted); !errors.Is(err, ErrProbe) {
		t.Fatalf("기대와 다른 리비전의 응답을 수락: %v", err)
	}
}
