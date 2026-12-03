package agentwire

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestInventoryInboxSerialLengthBoundaries(t *testing.T) {
	for _, length := range []int{0, 1, 20, 21, 256} {
		serial := bytes.Repeat([]byte{1}, length)
		report := []byte{2}
		frame, err := InventoryInboxFrame(serial, report)
		if length == 0 || length > 20 {
			if !errors.Is(err, ErrFrame) {
				t.Fatalf("serial length %d: err = %v, want ErrFrame", length, err)
			}
			continue
		}
		gotSerial, gotReport, inventory := ReadInventoryInboxFrame(frame)
		if err != nil || !inventory || !bytes.Equal(gotSerial, serial) || !bytes.Equal(gotReport, report) {
			t.Fatalf("serial length %d: frame = %x, err = %v", length, frame, err)
		}
	}
}

func TestParseInventoryRejectsOversizedSnapshot(t *testing.T) {
	now := time.Now()
	hello := &Hello{
		AgentId: "00000000-0000-4000-8000-000000000001", TargetId: "00000000-0000-4000-8000-000000000002",
		EnrollmentGeneration: 1, TrustGeneration: 1,
	}
	nodes := make([]runtime.KubernetesNode, runtime.KubernetesInventoryMaxNodes+1)
	for i := range nodes {
		nodes[i] = runtime.KubernetesNode{Name: fmt.Sprintf("node-%03d", i), Ready: true}
	}
	for _, count := range []int{runtime.KubernetesInventoryMaxNodes, len(nodes)} {
		report := InventoryObservation(hello, now, nodes[:count])
		report.Sequence, report.ObservedGeneration = 1, 1
		report.ReportProof = &ReportProof{AgentId: hello.AgentId, ReportSequence: 1}
		snapshot, err := ParseInventory(report, now)
		if count > runtime.KubernetesInventoryMaxNodes {
			if !errors.Is(err, ErrFrame) || len(snapshot.Nodes) != 0 {
				t.Fatalf("oversized snapshot: accepted nodes=%d, err=%v", len(snapshot.Nodes), err)
			}
		} else if err != nil || len(snapshot.Nodes) != count {
			t.Fatalf("snapshot at the limit: accepted nodes=%d, err=%v", len(snapshot.Nodes), err)
		}
	}
}
