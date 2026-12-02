package ports

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func TestJoinMaterialIsBoundAndConsumedOnceAcrossCopies(t *testing.T) {
	ref := EnrollmentRef{OperationID: OperationID{1}, NodeID: ID{2}}
	value := secretvalue.New([]byte("fixture"))
	material, err := NewJoinMaterial(ref, value)
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	sink := func(data []byte) error {
		if string(data) != "fixture" {
			t.Error("sink received unexpected material")
		}
		accepted.Add(1)
		return nil
	}
	foreign := EnrollmentRef{OperationID: ref.OperationID, NodeID: ID{3}}
	if err := material.Consume(foreign, sink); !errors.Is(err, ErrJoinMaterialUnavailable) {
		t.Fatalf("other enrollment got %v", err)
	}
	copied := *material
	var group sync.WaitGroup
	for _, candidate := range []*JoinMaterial{material, &copied} {
		group.Go(func() {
			if err := candidate.Consume(ref, sink); err != nil && !errors.Is(err, ErrJoinMaterialUnavailable) {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("sink received %d calls", accepted.Load())
	}
	if err := value.Reveal(sink); !errors.Is(err, secretvalue.ErrUnavailable) {
		t.Fatal("consumed material remained available")
	}
}
