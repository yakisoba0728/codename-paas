package cpipc

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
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
