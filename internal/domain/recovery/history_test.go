package recovery_test

import (
	"context"
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
)

var organization = work.ID{4, 5, 6}

func history(generation work.Generation, accepted uint64, head recovery.Head) recovery.History {
	return recovery.History{
		Installation: installation, Generation: generation, Checkpoint: head,
		Organizations: map[work.ID]recovery.OrganizationFloor{organization: {Accepted: accepted}},
	}
}

func TestHistoryUsesOnlyCommittedFloors(t *testing.T) {
	files := &watermarkFile{}
	_, sign := newSigningKey(t)
	witness, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	ctx := t.Context()
	cases := []struct {
		name    string
		current recovery.History
		witness recovery.Head
		want    recovery.HistorySource
	}{
		{"commit-preserving reconnect", history(2, 13, witness.Head), witness.Head, ""},
		{"bundle restart or unacknowledged local events", history(2, 12, witness.Head), witness.Head, ""},
		{"accepted operation lost", history(2, 11, witness.Head), witness.Head, recovery.LocalWatermark},
		{"previous database generation", history(1, 12, recovery.Head{}), witness.Head, recovery.LocalWatermark},
	}
	must(t, recovery.RecordCommitted(ctx, files, "api", history(2, 12, witness.Head)))
	must(t, recovery.RecordCommitted(ctx, files, "api", history(2, 11, witness.Head)))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkHistory(t, files, "api", tc.current, tc.witness, tc.want)
		})
	}
	checkHistory(t, files, "signer", history(2, 13, recovery.Head{}), witness.Head, recovery.IndependentCheckpoint)
}

type watermarkFile struct {
	data map[string][]byte
}

func (f *watermarkFile) Read(_ context.Context, key string) ([]byte, error) {
	return f.data[key], nil
}

func (f *watermarkFile) Update(_ context.Context, key string, merge func([]byte) ([]byte, error)) error {
	next, err := merge(f.data[key])
	if err != nil {
		return err
	}
	if f.data == nil {
		f.data = make(map[string][]byte)
	}
	f.data[key] = next
	return nil
}

func checkHistory(t *testing.T, files recovery.WatermarkFiles, role string, current recovery.History, witness recovery.Head,
	want recovery.HistorySource) {
	t.Helper()
	evidence, err := recovery.CheckHistory(t.Context(), files, role, current, witness)
	if want == "" {
		must(t, err)
		return
	}
	if !errors.Is(err, trust.ErrHistoryRegressed) || evidence.Source != want {
		t.Fatalf("history result %v, %v; want %s", evidence, err, want)
	}
}
