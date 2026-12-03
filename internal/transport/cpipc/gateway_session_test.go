//go:build linux

package cpipc

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/ports"
)

func TestGatewaySessionPeerProcess(t *testing.T) {
	mode := os.Getenv("CN_GATEWAY_SESSION_IPC_PROBE")
	if mode == "" {
		t.Skip("cross-UID harness")
	}
	uid, err := strconv.ParseUint(os.Getenv("CN_R2D_PEER_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := Endpoint{Path: "/fixture/socket/gateway-session.sock", PeerUID: uint32(uid)}
	organization := ports.ID{6: 0x40, 8: 0x80, 15: 1}
	if mode == "serve" {
		server, err := StartGatewaySessionSigner(t.Context(), endpoint,
			func(_ context.Context, input GatewaySessionRequest) (GatewaySessionResult, error) {
				if input.Session != organization || input.Action != "inspect-session" {
					return GatewaySessionResult{}, ErrDenied
				}
				return GatewaySessionResult{Frame: []byte("gateway fixture")}, nil
			},
			func(_ context.Context, input ports.RouteReportSessionRequest) (ports.RouteReportSession, error) {
				if input.Organization != organization {
					return ports.RouteReportSession{}, ErrDenied
				}
				return ports.RouteReportSession{Target: organization}, nil
			})
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(server.Wait())
	}
	session, report, err := NewGatewaySessionSigner(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	response, sessionErr := session(t.Context(), GatewaySessionRequest{Session: organization, Action: "inspect-session"})
	evidence, reportErr := report(t.Context(), ports.RouteReportSessionRequest{Organization: organization})
	switch mode {
	case "allowed":
		if sessionErr != nil || string(response.Frame) != "gateway fixture" || reportErr != nil || evidence.Target != organization {
			t.Fatalf("gateway failed to call signer: session=%v report=%v", sessionErr, reportErr)
		}
	case "wrong-client":
		assertGatewayPeerDenied(t, response, evidence, sessionErr, reportErr, ErrUnavailable)
	case "wrong-server":
		assertGatewayPeerDenied(t, response, evidence, sessionErr, reportErr, ErrDenied)
	default:
		t.Fatal("invalid test mode")
	}
}

func assertGatewayPeerDenied(t *testing.T, response GatewaySessionResult, evidence ports.RouteReportSession,
	sessionErr, reportErr, want error,
) {
	t.Helper()
	if !errors.Is(sessionErr, want) || len(response.Frame) != 0 || !errors.Is(reportErr, want) || evidence.Target != (ports.ID{}) {
		t.Fatalf("unauthorized gateway IPC result: session=%v report=%v", sessionErr, reportErr)
	}
}
