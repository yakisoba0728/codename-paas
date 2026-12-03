package recovery_test

import (
	"context"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
)

type replica map[uint64][]byte

func (r replica) PutCheckpoint(_ context.Context, seq uint64, body []byte) error {
	r[seq] = body
	return nil
}

func (r replica) GetCheckpoint(_ context.Context, seq uint64) ([]byte, error) {
	input, ok := r[seq]
	if !ok {
		return nil, recovery.ErrCheckpoint
	}
	return input, nil
}

func TestCheckpointReplicaRejectsTamperAndMissingSuffix(t *testing.T) {
	ctx := t.Context()
	key, sign := newSigningKey(t)
	base := recovery.Head{}
	first, err := recovery.SignCheckpoint(base, installation, 1, recovery.TrustAdvanced, recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	second, err := recovery.SignCheckpoint(first.Head, installation, 1, recovery.SessionRevoked, recovery.SubjectRef("user/"+operator.String()+"/session/"+installation.String()), now, sign)
	must(t, err)

	log := replica{}
	_, err = recovery.Replicate(ctx, log, installation, base, second.Head, []recovery.Checkpoint{first}, key)
	requireError(t, err, recovery.ErrCheckpoint)
	if len(log) != 0 {
		t.Fatal("invalid batch published a partial chain")
	}
	head, err := recovery.Replicate(ctx, log, installation, base, second.Head, []recovery.Checkpoint{first, second}, key)
	must(t, err)
	got, err := recovery.ReadSuffix(ctx, log, installation, first.Head, head, key)
	must(t, err)
	if len(got) != 1 || got[0].Head != head {
		t.Fatal("wrong suffix from replica")
	}
	log[2][0] ^= 1
	_, err = recovery.ReadSuffix(ctx, log, installation, first.Head, head, key)
	requireError(t, err, recovery.ErrCheckpoint)
	delete(log, 2)
	_, err = recovery.ReadSuffix(ctx, log, installation, first.Head, head, key)
	requireError(t, err, recovery.ErrCheckpoint)
}
