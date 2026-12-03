package bootstrap

import (
	"context"
	"errors"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type inventoryFixtureTx struct{ ports.TenantTx }

func (inventoryFixtureTx) RecordKubernetesInventory(context.Context, runtime.KubernetesInventory, []byte, []byte, func([]byte) bool) error {
	return nil
}

func TestMalformedInventoryFramesAreRejected(t *testing.T) {
	agent := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	noProof, err := agentwire.Encode(&agentwire.Observation{KubernetesInventory: &agentv1.KubernetesInventory{TargetId: "0190d2a4-5b8c-7d6e-8f00-000000000001"}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"serial-less unknown reason 99", append([]byte{0, 0, 99}, agent...)},
		{"serial-less zero agent", append([]byte{0, 0, 1}, make([]byte, 16)...)},
		{"serial-less truncated", []byte{0, 0, 1, 2}},
		{"serial length 255", append([]byte{0, 255}, make([]byte, 300)...)},
		{"undecodable payload", []byte{0, 1, 7, 0xff, 0xff}},
		{"report without proof agent", append([]byte{0, 1, 7}, noProof...)},
	}
	for _, c := range cases {
		handled, err := ProcessKubernetesInventoryFrame(context.Background(), inventoryFixtureTx{}, c.frame)
		if !handled || !errors.Is(err, errcode.AGENT003) {
			t.Errorf("%s: handled=%v err=%v, want AGENT003", c.name, handled, err)
		}
	}
}
