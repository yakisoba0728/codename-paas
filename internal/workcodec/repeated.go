package workcodec

import (
	"cmp"
	"net/netip"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var setKeys = map[protoreflect.FullName][]protoreflect.Name{
	"codename.agent.v1.Heartbeat.observation_watermarks":             {"resource_id"},
	"codename.agent.v1.Hello.capabilities":                           {},
	"codename.agent.v1.Hello.roles":                                  {},
	"codename.agent.v1.HelloResult.capabilities":                     {},
	"codename.agent.v1.HelloResult.resource_watermarks":              {"resource_id"},
	"codename.agent.v1.ReceiptAck.resource_watermarks":               {"resource_id"},
	"codename.agent.v1.HistoryRegression.resource_watermarks":        {"resource_id"},
	"codename.agent.v1.ResourceObservation.docker_serving_revisions": {"instance_id"},
	"codename.agent.v1.EnrollmentRequest.roles":                      {},
	"codename.agent.v1.Observation.capabilities":                     {},
	"codename.agent.v1.KubernetesInventory.nodes":                    {"name"},
	"codename.agent.v1.KubernetesNode.labels":                        {"key"},
	"codename.agent.v1.KubernetesNode.taints":                        {"key", "effect"},
	"codename.agent.v1.Observation.resources":                        {"resource_id", "placement_id", "service_id", "slot"},
	"codename.agent.v1.ResourceObservation.conditions":               {},
	"codename.agent.v1.RouteTransitionEvidence.backends":             {"backend_id"},
	"codename.agent.v1.WorkReceipt.tunnel_connectors":                {"connector_id"},
	"codename.agent.v1.WorkReceipt.resource_ids":                     {},
	"codename.agent.v1.EnsureRevision.secrets":                       {"key"},
	"codename.agent.v1.EnsureRevision.volumes":                       {"mount_path"},
	"codename.agent.v1.EnsureRevision.ports":                         {"name"},
	"codename.agent.v1.WorkloadSettings.environment":                 {"key"},
	"codename.agent.v1.WorkloadSettings.required_node_labels":        {"key"},
	"codename.agent.v1.RunBuild.build_args":                          {"key"},
	"codename.agent.v1.RunBuild.secrets":                             {"key"},
	"codename.agent.v1.ApplyRoute.backends":                          {"uid"},
	"codename.agent.v1.ResourceObservation.ready_edge_backends":      nil,
}

func appendList(dst []byte, field protoreflect.FieldDescriptor, list protoreflect.List) ([]byte, error) {
	ordered, err := orderList(field, list)
	if err != nil {
		return nil, err
	}
	if field.IsPacked() {
		dst = append(protowire.AppendTag(dst, field.Number(), protowire.BytesType), 0)
		start := len(dst)
		for _, item := range ordered {
			if dst, err = appendField(dst, field, item, false); err != nil {
				return nil, err
			}
		}
		return appendLength(dst, start), nil
	}
	for _, item := range ordered {
		dst, err = appendField(dst, field, item, true)
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func orderList(field protoreflect.FieldDescriptor, list protoreflect.List) ([]protoreflect.Value, error) {
	values := make([]protoreflect.Value, list.Len())
	for i := range values {
		values[i] = list.Get(i)
	}
	keys, isSet := setKeys[field.FullName()]
	switch {
	case isSet:
		return values, sortSet(field, values, keys)
	case field.FullName() == "codename.agent.v1.RouteAddressEvidence.public_ips":
		return values, sortPublicIPs(field, values)
	case field.FullName() == "codename.agent.v1.LogBatch.entries":
		if !strictlyIncreasing(values, func(a, b protoreflect.Value) int { return compareFields(a, b, []protoreflect.Name{"offset"}) }) {
			return nil, invalidField(field)
		}
		return values, nil
	case field.FullName() == "codename.agent.v1.CertificateResult.certificate_chain_der",
		field.FullName() == "codename.agent.v1.EnrollmentResult.certificate_chain_der":
		return values, nil
	default:
		return nil, invalidField(field)
	}
}

func sortSet(field protoreflect.FieldDescriptor, values []protoreflect.Value, keys []protoreflect.Name) error {
	compare := func(a, b protoreflect.Value) int {
		if len(keys) != 0 {
			return compareFields(a, b, keys)
		}
		return compareScalar(field.Kind(), a, b)
	}
	slices.SortFunc(values, compare)
	if !strictlyIncreasing(values, compare) {
		return invalidField(field)
	}
	return nil
}

func strictlyIncreasing(values []protoreflect.Value, compare func(protoreflect.Value, protoreflect.Value) int) bool {
	for i := 1; i < len(values); i++ {
		if compare(values[i-1], values[i]) >= 0 {
			return false
		}
	}
	return true
}

func compareFields(a, b protoreflect.Value, keys []protoreflect.Name) int {
	left, right := a.Message(), b.Message()
	for _, name := range keys {
		field := left.Descriptor().Fields().ByName(name)
		if order := compareScalar(field.Kind(), left.Get(field), right.Get(field)); order != 0 {
			return order
		}
	}
	return 0
}

func compareScalar(kind protoreflect.Kind, a, b protoreflect.Value) int {
	if kind == protoreflect.EnumKind {
		return cmp.Compare(a.Enum(), b.Enum())
	}
	if kind == protoreflect.Uint32Kind || kind == protoreflect.Uint64Kind {
		return cmp.Compare(a.Uint(), b.Uint())
	}
	return cmp.Compare(a.String(), b.String())
}

func sortPublicIPs(field protoreflect.FieldDescriptor, values []protoreflect.Value) error {
	addresses := make([]netip.Addr, len(values))
	for i, value := range values {
		text := value.String()
		address, err := netip.ParseAddr(text)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.String() != text {
			return invalidField(field)
		}
		addresses[i] = address
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	for i, address := range addresses {
		if i > 0 && address == addresses[i-1] {
			return invalidField(field)
		}
		values[i] = protoreflect.ValueOfString(address.String())
	}
	return nil
}
