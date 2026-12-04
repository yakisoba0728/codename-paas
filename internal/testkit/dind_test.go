//go:build integration

package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/client"
)

func TestDinDOptions(t *testing.T) {
	if _, err := (DinDNode{}).NewClient(); err == nil {
		t.Fatal("SDK client opened without an enabled socket")
	}
	temp := filepath.Join(t.TempDir(), strings.Repeat("x", 108))
	if err := os.Mkdir(temp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", temp)
	ctx, nodes := DinDWithOptions(t, DinDOptions{Prefix: "cn-r0b2-api-", UnixSocket: true})
	if len(nodes) != 3 {
		t.Fatalf("expected three Docker nodes, got %d", len(nodes))
	}
	ids := make(map[string]bool)
	for _, node := range nodes {
		if !strings.HasPrefix(node.Name, "cn-r0b2-api-") {
			t.Fatalf("unexpected node name: %s", node.Name)
		}
		engine, err := node.NewClient()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = engine.Close() })
		info, err := engine.Info(ctx, client.InfoOptions{})
		if err != nil || info.Info.ID == "" || ids[info.Info.ID] {
			t.Fatalf("cannot verify independent Docker endpoint: %v", err)
		}
		ids[info.Info.ID] = true
	}
}
