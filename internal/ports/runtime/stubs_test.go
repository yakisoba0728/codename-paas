package runtime

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

type volumeAction struct{ ref ResourceRef }

func (v volumeAction) Kind() work.ActionKind { return work.ActionEnsureVolume }
func (v volumeAction) Resource() ResourceRef { return v.ref }

func TestExecutorReceivesBoundAction(t *testing.T) {
	key := WorkKey{InstallationID: ID{1}, OrganizationID: ID{2}, OperationID: ID{3}, TargetID: ID{4}}
	target := TargetRef{Kind: work.RuntimeDocker, TargetID: key.TargetID, AgentID: ID{5}}
	resource := ResourceRef{ID: ID{6}, Generation: 1, Fence: 2}
	action := volumeAction{ref: resource}
	digest := Digest{7}
	other := target
	other.TargetID = ID{8}
	if _, err := BindVerifiedEnvelope(key, other, action, digest); err == nil {
		t.Fatal("envelope bound the wrong target")
	}
	envelope, err := BindVerifiedEnvelope(key, target, action, digest)
	if err != nil {
		t.Fatal(err)
	}
	stub := RuntimeExecutorStub{ApplyWork: func(_ context.Context, got VerifiedEnvelope) (Receipt, error) {
		if got.Key() != key || got.Target() != target || got.Digest() != digest || got.Action().Kind() != work.ActionEnsureVolume {
			t.Error("bound work was replaced")
		}
		return Receipt{Outcome: OutcomeObserved, Resource: got.Action().Resource()}, nil
	}}
	if _, err := stub.Apply(t.Context(), VerifiedEnvelope{}); !errors.Is(err, ErrUnconfiguredExecutor) {
		t.Fatalf("accepted an empty envelope: %v", err)
	}
	receipt, err := stub.Apply(t.Context(), envelope)
	if err != nil || receipt.Outcome != OutcomeObserved || receipt.Resource != resource {
		t.Fatalf("unexpected receipt %+v: %v", receipt, err)
	}
}
