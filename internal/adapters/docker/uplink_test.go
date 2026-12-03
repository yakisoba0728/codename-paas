package docker

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestUplinkOptionsRequirePrivatePeersAndPinnedImage(t *testing.T) {
	const image = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	base := UplinkOptions{
		Address: netip.MustParseAddr("10.0.0.10"), Peers: []netip.Addr{netip.MustParseAddr("10.0.0.11")},
		Image: image, Executable: "/usr/local/bin/codename-agent",
	}
	validated, err := base.validated()
	if err != nil {
		t.Fatal(err)
	}
	validated.Peers[0] = netip.MustParseAddr("10.0.0.12")
	if validated.Peers[0] == base.Peers[0] {
		t.Fatal("validated relay peers shared mutable storage")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*UplinkOptions)
	}{
		{"public listener", func(opts *UplinkOptions) { opts.Address = netip.MustParseAddr("8.8.8.8") }},
		{"empty allowlist", func(opts *UplinkOptions) { opts.Peers = nil }},
		{"unspecified peer", func(opts *UplinkOptions) { opts.Peers = []netip.Addr{netip.IPv4Unspecified()} }},
		{"duplicate peers", func(opts *UplinkOptions) { opts.Peers = []netip.Addr{base.Peers[0], base.Peers[0]} }},
		{"image tag", func(opts *UplinkOptions) { opts.Image = "registry.example/relay:latest" }},
		{"relative executable", func(opts *UplinkOptions) { opts.Executable = "codename-agent" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := options.validated(); !errors.Is(err, errcode.RUN002) {
				t.Fatalf("unsafe uplink enrollment accepted: %v", err)
			}
		})
	}
}
