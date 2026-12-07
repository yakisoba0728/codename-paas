package cpipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRegistryCollectionConflictDoesNotEscapeSupplyFinalize(t *testing.T) {
	for method, want := range map[string]error{
		supplyFinalize: errcode.RegistryCollectionInProgress,
		supplyLoad:     ErrUnavailable,
	} {
		t.Run(method, func(t *testing.T) {
			link, peer := net.Pipe()
			defer func() { _ = link.Close(); _ = peer.Close() }()
			if err := link.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if _, err := readFrame[request](peer); err != nil {
					done <- err
					return
				}
				done <- writeFrame(peer, reply{Status: registryCollectionConflict})
			}()
			_, err := exchangeWithRequestLimit[work.ID](link, request{Method: method}, maxBody)
			if !errors.Is(err, want) {
				t.Fatalf("수집 충돌 응답: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTransitionObservationPendingStaysOnTheReviewCall(t *testing.T) {
	for method, pending := range map[string]bool{transitionReviewPath: true, transitionConfirmPath: true, routeTransitionCheckPath: false} {
		t.Run(method, func(t *testing.T) {
			link, peer := net.Pipe()
			defer func() { _ = link.Close(); _ = peer.Close() }()
			if err := link.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if _, err := readFrame[request](peer); err != nil {
					done <- err
					return
				}
				done <- writeFrame(peer, reply{Status: transitionObservationPending})
			}()
			_, err := exchangeWithRequestLimit[work.ID](link, request{Method: method}, maxBody)
			if errors.Is(err, ports.ErrTransitionObservationPending) != pending || (!pending && !errors.Is(err, ErrUnavailable)) {
				t.Fatalf("observation pending reply: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTransitionReviewServerReportsObservationPending(t *testing.T) {
	for method, want := range map[string]string{
		transitionReviewPath:     transitionObservationPending,
		transitionConfirmPath:    transitionObservationPending,
		routeTransitionCheckPath: "unavailable",
	} {
		t.Run(method, func(t *testing.T) {
			if got := pendingReviewReply(t, method); got != want {
				t.Fatalf("reply status %q, want %q", got, want)
			}
		})
	}
}

// pendingReviewReply serves one call whose handler reports a pending
// observation and returns the status the caller reads.
func pendingReviewReply(t *testing.T, method string) string {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		serveCallWithRequestLimit(t.Context(), conn, map[string]handler{
			method: func(context.Context, json.RawMessage) (json.RawMessage, error) {
				return nil, fmt.Errorf("review: %w", ports.ErrTransitionObservationPending)
			},
		}, maxBody, func() {})
	}()
	var dialer net.Dialer
	conn, err := dialer.DialContext(t.Context(), "unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writeLimitedFrame(conn, request{Method: method}, maxBody); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame[reply](conn)
	if err != nil {
		t.Fatal(err)
	}
	return got.Status
}
