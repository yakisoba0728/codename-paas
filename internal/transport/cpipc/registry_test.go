//go:build linux

package cpipc

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRegistryPeerProcess(t *testing.T) {
	mode := os.Getenv("CN_REGISTRY_IPC_PROBE")
	if mode == "" {
		t.Skip("cross-UID harness")
	}
	uid, err := strconv.ParseUint(os.Getenv("CN_R2D_PEER_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := Endpoint{Path: "/fixture/socket/registry.sock", PeerUID: uint32(uid)}
	ref := registryInspectionFixture()
	keyIDs := map[ports.SecretPurpose]string{"registry-pull": "fixture-id"}
	if mode == "serve" {
		server, err := StartRegistryInspection(t.Context(), endpoint, func(_ context.Context, input ports.RegistryInspection) ([]string, error) {
			if input != ref {
				return nil, ErrDenied
			}
			return []string{"linux/amd64"}, nil
		}, keyIDs)
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(server.Wait())
	}
	inspect, err := NewRegistryInspector(endpoint, keyIDs)
	if err != nil {
		t.Fatal(err)
	}
	platforms, err := inspect(t.Context(), ref)
	switch mode {
	case "allowed":
		checkRegistryKeyAgreement(t, endpoint, ref, keyIDs)
		if err != nil || !slices.Equal(platforms, []string{"linux/amd64"}) {
			t.Fatalf("authorized inspection failed: %v", err)
		}
		ref.PullVersion = work.ID{}
		if _, err := inspect(t.Context(), ref); !errors.Is(err, ErrDenied) {
			t.Fatalf("unbound credential version accepted: %v", err)
		}
	case "wrong-client":
		if err == nil || len(platforms) != 0 {
			t.Fatal("unapproved peer received registry evidence")
		}
	case "wrong-server":
		if !errors.Is(err, ErrDenied) {
			t.Fatal("unapproved server UID was accepted")
		}
	default:
		t.Fatal("invalid test mode")
	}
}

func checkRegistryKeyAgreement(t *testing.T, endpoint Endpoint, ref ports.RegistryInspection, keyIDs map[ports.SecretPurpose]string) {
	t.Helper()
	if err := CheckRegistryKeyring(t.Context(), endpoint, keyIDs); err != nil {
		t.Fatal("matching active key roster was rejected")
	}
	retired := map[ports.SecretPurpose]string{"registry-pull": "retired"}
	if err := CheckRegistryKeyring(t.Context(), endpoint, retired); !errors.Is(err, ErrDenied) {
		t.Fatal("mismatched active key roster was accepted")
	}
	stale, err := NewRegistryInspector(endpoint, retired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stale(t.Context(), ref); !errors.Is(err, ErrDenied) {
		t.Fatal("registry request with mismatched active keys was accepted")
	}
}

func registryInspectionFixture() ports.RegistryInspection {
	id := func(number byte) work.ID { return work.ID{6: 0x40, 8: 0x80, 15: number} }
	return ports.RegistryInspection{
		Scope:       model.ScopeRef{InstallationID: id(1), OrganizationID: id(2), ProjectID: id(3), EnvironmentID: id(4)},
		Application: id(5), Registry: id(6), PullVersion: id(7),
		ApplicationGeneration: 2, RegistryGeneration: 3, TrustGeneration: 4, Digest: work.Digest{1},
	}
}
