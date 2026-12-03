package agentwire

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"time"

	agent "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/proto"
)

const (
	KubernetesInventoryCapability = "kubernetes-node-inventory"
	inventoryInboxBytes           = 1 << 18
	inventorySerialBytes          = 20
	inventoryMaxLabels            = 256
)

// InventoryFitsInbox checks whether a signed observation fits with its certificate serial.
func InventoryFitsInbox(report *Observation) bool {
	return proto.Size(report)+inventorySerialBytes+2 <= inventoryInboxBytes
}

func InventorySigningInput(report *Observation) ([]byte, error) {
	return workcodec.SigningInput(report)
}

// Inventory frames in the shared inbox use tag zero, an invalid protobuf field tag.
func InventoryInboxFrame(serial, report []byte) ([]byte, error) {
	serialSize := len(serial)
	if serialSize == 0 || serialSize > inventorySerialBytes || len(report) == 0 || len(report) > inventoryInboxBytes-serialSize-2 {
		return nil, ErrFrame
	}
	frame := make([]byte, 0, len(report)+len(serial)+2)
	frame = append(frame, 0, byte(serialSize))
	frame = append(frame, serial...)
	return append(frame, report...), nil
}

// InventoryRejectionFrame carries authenticated gateway metadata without the rejected report.
func InventoryRejectionFrame(rejection runtime.InventoryRejection) []byte {
	frame := []byte{0, 0, byte(rejection.Reason)}
	frame = append(frame, rejection.Agent[:]...)
	return binary.BigEndian.AppendUint32(frame, rejection.Suppressed)
}

func ReadInventoryRejectionFrame(frame []byte) (runtime.InventoryRejection, bool) {
	var rejection runtime.InventoryRejection
	end := len(rejection.Agent) + 3
	if (len(frame) != end && len(frame) != end+4) || frame[0] != 0 || frame[1] != 0 {
		return rejection, false
	}
	rejection.Agent = work.ID(frame[3:end])
	rejection.Reason = runtime.InventoryRejectionReason(frame[2])
	rejection.Gateway = true
	if len(frame) != end {
		rejection.Suppressed = binary.BigEndian.Uint32(frame[end:])
	}
	return rejection, rejection.Agent != (work.ID{}) && rejection.Reason.GatewayAllowed()
}

var ErrInventoryTime = errors.New("inventory observation outside freshness window")

func ReadInventoryInboxFrame(frame []byte) (serial, report []byte, inventory bool) {
	if len(frame) == 0 || frame[0] != 0 {
		return nil, nil, false
	}
	if len(frame) < 2 || frame[1] == 0 || frame[1] > inventorySerialBytes || len(frame) <= 2+int(frame[1]) {
		return nil, nil, true
	}
	end := 2 + int(frame[1])
	return frame[2:end], frame[end:], true
}

func KubernetesInventoryPeer(h *Hello) bool {
	return h != nil && h.TargetKind == ClusterTarget &&
		slices.Contains(h.Roles, ClusterConnector)
}

func InventoryObservation(h *Hello, at time.Time, nodes []runtime.KubernetesNode) *Observation {
	frame := &Observation{ObservedAt: workcodec.Timestamp(at), KubernetesInventory: &agent.KubernetesInventory{
		TargetId: h.TargetId, EnrollmentGeneration: h.EnrollmentGeneration, TrustGeneration: h.TrustGeneration,
	}}
	for _, node := range nodes {
		row := &agent.KubernetesNode{Name: node.Name, Ready: node.Ready, Unschedulable: node.Unschedulable,
			Labels: inventoryValues(node.Labels)}
		for _, taint := range node.Taints {
			row.Taints = append(row.Taints, &agent.KubernetesNodeTaint{Key: taint.Key, Effect: taint.Effect})
		}
		frame.KubernetesInventory.Nodes = append(frame.KubernetesInventory.Nodes, row)
	}
	return frame
}

func inventoryValues(source map[string]string) []*agent.InventoryValue {
	result := make([]*agent.InventoryValue, 0, len(source))
	for key, value := range source {
		result = append(result, &agent.InventoryValue{Key: key, Value: value})
	}
	return result
}

func ParseInventory(report *Observation, now time.Time) (runtime.KubernetesInventory, error) {
	var result runtime.KubernetesInventory
	snapshot, proof := report.GetKubernetesInventory(), report.GetReportProof()
	if snapshot == nil || proof == nil || report.ObservedAt == nil || report.ObservedAt.CheckValid() != nil ||
		report.Sequence == 0 || report.Sequence > math.MaxInt64 || report.Sequence != report.ObservedGeneration ||
		report.Sequence != proof.ReportSequence || snapshot.EnrollmentGeneration == 0 || snapshot.EnrollmentGeneration > math.MaxInt64 ||
		snapshot.TrustGeneration == 0 || snapshot.TrustGeneration > math.MaxInt64 || len(snapshot.Nodes) > runtime.KubernetesInventoryMaxNodes ||
		len(report.Resources) != 0 || len(report.Capabilities) != 0 {
		return result, ErrFrame
	}
	target, a := work.ParseID(snapshot.TargetId)
	agentID, b := work.ParseID(proof.AgentId)
	at := report.ObservedAt.AsTime()
	if a != nil || b != nil || target == (work.ID{}) || agentID == (work.ID{}) {
		return result, ErrFrame
	}
	if at.After(now.Add(10*time.Second)) || now.Sub(at) > runtime.KubernetesInventoryMaxAge {
		return result, ErrInventoryTime
	}
	result = runtime.KubernetesInventory{Target: target, Agent: agentID, ObservedAt: at, Enrollment: int64(snapshot.EnrollmentGeneration),
		Trust: int64(snapshot.TrustGeneration), Generation: int64(report.Sequence), Nodes: make([]runtime.KubernetesNode, 0, len(snapshot.Nodes))}
	names := make(map[string]bool, len(snapshot.Nodes))
	for _, row := range snapshot.Nodes {
		name := row.GetName()
		if names[name] {
			return runtime.KubernetesInventory{}, ErrFrame
		}
		names[name] = true
		node, err := parseInventoryNode(row)
		if err != nil {
			return runtime.KubernetesInventory{}, ErrFrame
		}
		result.Nodes = append(result.Nodes, node)
	}
	return result, nil
}

func parseInventoryNode(row *agent.KubernetesNode) (runtime.KubernetesNode, error) {
	if row == nil || len(row.Taints) > 64 {
		return runtime.KubernetesNode{}, ErrFrame
	}
	if name, err := validate.DNSName(row.Name); err != nil || name != row.Name {
		return runtime.KubernetesNode{}, ErrFrame
	}
	if len(row.Labels) > inventoryMaxLabels {
		return runtime.KubernetesNode{Name: row.Name, InventoryLimited: true}, nil
	}
	labels, ok := parseInventoryLabels(row.Labels)
	if !ok {
		return runtime.KubernetesNode{}, ErrFrame
	}
	node := runtime.KubernetesNode{Name: row.Name, Ready: row.Ready, Unschedulable: row.Unschedulable,
		Labels: labels, Taints: make([]runtime.KubernetesNodeTaint, 0, len(row.Taints))}
	for _, t := range row.Taints {
		if t == nil || t.Key == "" || validate.Text(t.Key, 317) != nil ||
			(t.Effect != "NoSchedule" && t.Effect != "NoExecute" && t.Effect != "PreferNoSchedule") {
			return runtime.KubernetesNode{}, ErrFrame
		}
		node.Taints = append(node.Taints, runtime.KubernetesNodeTaint{Key: t.Key, Effect: t.Effect})
	}
	return node, nil
}

func parseInventoryLabels(items []*agent.InventoryValue) (map[string]string, bool) {
	result := make(map[string]string, len(items))
	for _, item := range items {
		if item == nil || item.Key == "" || validate.Text(item.Key, 317) != nil || validate.Text(item.Value, 128) != nil {
			return nil, false
		}
		if _, ok := result[item.Key]; ok {
			return nil, false
		}
		result[item.Key] = item.Value
	}
	return result, true
}

func VerifyInventorySignature(report *Observation, key ed25519.PublicKey) error {
	input, err := InventorySigningInput(report)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, input, report.GetReportProof().GetSignature()) {
		return ErrFrame
	}
	return nil
}
