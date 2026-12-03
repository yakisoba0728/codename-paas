package workcodec

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestWorkKeyInputKeepsBlueprintFields(t *testing.T) {
	envelope := benchEnvelope(t)
	expected := proto.CloneOf(envelope)
	message := expected.ProtoReflect()
	fields := message.Descriptor().Fields()
	for i := range fields.Len() {
		if n := fields.Get(i).Number(); (n < 1 || n > 10) && n != 14 && n != 15 && (n < 27 || n > 29) {
			message.Clear(fields.Get(i))
		}
	}
	digest, err := InputDigest(envelope.Input)
	if err != nil {
		t.Fatal(err)
	}
	expected.InputDigest = digest[:]
	want, err := preimage("work-key", expected)
	if err != nil {
		t.Fatal(err)
	}
	got, err := WorkKeyInput(envelope)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("work key input differs from envelope fields 1-10, 14, 15 and 27-29: %v", err)
	}
}
