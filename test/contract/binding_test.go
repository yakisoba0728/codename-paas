package contract_test

import (
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/workcodec"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestEnvelopeDigestRejectsMissingBindings(t *testing.T) {
	vectors := loadVectors(t)
	envelope := new(agentv1.SignedEnvelope)
	if _, err := encodeVector(t, "work-envelope", vectors["work-envelope"], envelope, vectors); err != nil {
		t.Fatal(err)
	}
	for _, field := range []protoreflect.Name{
		"installation_id", "org_id", "agent_id", "target_id", "operation_id", "resource_id",
		"target_kind", "role", "scope", "signing_format", "input", "input_digest", "work_digest",
	} {
		t.Run(string(field), func(t *testing.T) {
			missing := proto.CloneOf(envelope)
			message := missing.ProtoReflect()
			descriptor := message.Descriptor().Fields().ByName(field)
			if !message.Has(descriptor) {
				t.Fatal("fixture is missing the binding field")
			}
			message.Clear(descriptor)
			if err := workcodec.CheckEnvelopeDigests(missing); err == nil {
				t.Fatal("digest validation accepted a missing binding")
			}
		})
	}
}
