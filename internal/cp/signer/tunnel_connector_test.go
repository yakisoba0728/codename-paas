package signer

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestPinTunnelRemote(t *testing.T) {
	id := func(last byte) work.ID { return work.ID{15: last} }
	binding := ports.TunnelConnectorBinding{Tunnel: id(1), Group: id(2), Generation: 2, Fence: 18}
	delivery := func(tunnel, remote work.ID, retire bool) []byte {
		raw, err := workcodec.EncodeTunnelConnector(tunnel, binding.Group, remote, id(3), id(4), work.ID{}, work.Digest{1}, []byte("sealed"), retire)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first, proposed := id(5), id(6)
	for name, test := range map[string]struct {
		firstSigned, proposal []byte
		establish, retire     bool
		want                  work.ID
		denied                bool
	}{
		"signed delivery overrides the proposal":   {firstSigned: delivery(binding.Tunnel, first, false), proposal: delivery(binding.Tunnel, proposed, false), want: first},
		"signed delivery overrides a connect":      {firstSigned: delivery(binding.Tunnel, first, false), proposal: delivery(binding.Tunnel, proposed, false), establish: true, want: first},
		"approved connect establishes":             {proposal: delivery(binding.Tunnel, proposed, false), establish: true, want: proposed},
		"nothing signed and no connect":            {proposal: delivery(binding.Tunnel, proposed, false), denied: true},
		"signed delivery of another tunnel":        {firstSigned: delivery(id(7), first, false), proposal: delivery(binding.Tunnel, proposed, false), denied: true},
		"signed retirement names no remote":        {firstSigned: delivery(binding.Tunnel, work.ID{}, true), proposal: delivery(binding.Tunnel, proposed, false), denied: true},
		"connect proposing a retirement":           {proposal: delivery(binding.Tunnel, work.ID{}, true), establish: true, denied: true},
		"undecodable signed delivery":              {firstSigned: []byte{0xff}, proposal: delivery(binding.Tunnel, proposed, false), establish: true, denied: true},
		"retirement carries no remote to pin":      {proposal: delivery(binding.Tunnel, work.ID{}, true), retire: true},
		"retirement ignores what was signed first": {firstSigned: delivery(binding.Tunnel, first, false), retire: true},
	} {
		t.Run(name, func(t *testing.T) {
			approved := binding
			approved.Retire = test.retire
			pinned, err := PinTunnelRemote(approved, test.firstSigned, test.proposal, test.establish)
			if test.denied != errors.Is(err, errcode.TUN001) || (!test.denied && err != nil) {
				t.Fatalf("pin returned %v", err)
			}
			approved.Remote = test.want
			if pinned != approved {
				t.Fatalf("pin changed the binding to %+v", pinned)
			}
		})
	}
}
