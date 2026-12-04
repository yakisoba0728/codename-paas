package recovery_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

var operator = work.ID{9, 8, 7}

type recoveryStore struct {
	state                      recovery.State
	events                     []recovery.EventKind
	checkpoints                []recovery.Checkpoint
	subjects                   []recovery.SubjectKey
	proof                      []byte
	nodesReady, providersReady bool
	hold                       model.PhaseChange
	emergencyReason            string
}

func (r *recoveryStore) InRecovery(ctx context.Context, _ work.ID, run func(context.Context, recovery.Tx, recovery.State) error) error {
	tx := *r
	tx.events = slices.Clone(tx.events)
	tx.checkpoints = slices.Clone(tx.checkpoints)
	tx.subjects = slices.Clone(tx.subjects)
	if err := run(ctx, &tx, r.state); err != nil {
		return err
	}
	*r = tx
	return nil
}

func (r *recoveryStore) ReapplyDenial(_ context.Context, entry recovery.Checkpoint, subject recovery.SubjectKey) error {
	r.events = append(r.events, entry.Kind)
	r.subjects = append(r.subjects, subject)
	return nil
}
func (r *recoveryStore) CheckpointVerifier(_ context.Context, key ed25519.PublicKey) (recovery.CheckpointVerifier, error) {
	return recovery.NewCheckpointVerifier(r.state.Installation, r.state.Checkpoint, key)
}

func (r *recoveryStore) AppendCheckpointSuffix(_ context.Context, entries []recovery.Checkpoint, _ ed25519.PublicKey) error {
	r.checkpoints = append(r.checkpoints, entries...)
	return nil
}
func (r *recoveryStore) PrepareEmergency(_ context.Context, _ work.ID, reason string) error {
	r.emergencyReason = reason
	return nil
}
func (r *recoveryStore) InstallFence(_ context.Context, _ recovery.FenceRequest, proof []byte) error {
	r.proof = slices.Clone(proof)
	return nil
}
func (*recoveryStore) ConfirmAdministrator(context.Context, work.ID) error { return nil }
func (r *recoveryStore) VerifyNodeReissuance(context.Context, work.Generation) error {
	if !r.nodesReady {
		return recovery.ErrRestore
	}
	return nil
}
func (r *recoveryStore) VerifyProviderReissuance(_ context.Context, _ work.Generation, emergency bool) error {
	if !r.providersReady || emergency != (r.emergencyReason != "") {
		return recovery.ErrRestore
	}
	return nil
}
func (r *recoveryStore) SaveRecoveryState(_ context.Context, state recovery.State) error {
	r.state = state
	return nil
}
func (r *recoveryStore) HoldHistoryRegression(_ context.Context, evidence recovery.Regression, change model.PhaseChange) error {
	if evidence.Installation != r.state.Installation {
		return recovery.ErrHistory
	}
	r.hold = change
	return change.Validate()
}

type localAuthority struct {
	sign   func([]byte) ([]byte, error)
	denied recovery.Stage
}

func (l localAuthority) Authorize(_ context.Context, _ work.ID, step recovery.Stage) (work.ID, error) {
	if step == l.denied {
		return work.ID{}, recovery.ErrRestore
	}
	return operator, nil
}

func (l localAuthority) SignTransition(_ context.Context, req recovery.FenceRequest) ([]byte, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	signature, err := l.sign(body)
	if err != nil {
		return nil, err
	}
	return append(signature, body...), nil
}

func TestRecoveryFencesOldGenerationAfterCheckpointReplay(t *testing.T) {
	ctx := t.Context()
	key, sign := newSigningKey(t)
	genesis, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, recovery.SubjectRef("installation/"+installation.String()), now, sign)
	must(t, err)
	event, err := recovery.SignCheckpoint(genesis.Head, installation, 2, recovery.ProviderRevoked, recovery.SubjectRef("org/"+installation.String()+"/provider/"+operator.String()), now, sign)
	must(t, err)
	state, err := recovery.LockedState(recovery.History{Installation: installation, Generation: 2, Checkpoint: genesis.Head}, 4)
	must(t, err)
	store := &recoveryStore{state: state}
	service, err := recovery.New(store, localAuthority{sign: sign})
	must(t, err)
	must(t, recovery.HoldDetected(ctx, store, recovery.Regression{
		Installation: installation, Source: recovery.AgentHello, EvidenceDigest: work.Digest{1},
	}))
	if store.hold.Reason != model.ReasonCPHistoryRegressed {
		t.Fatal("signer evidence did not hold work")
	}
	requireError(t, store.state.WriterState().Check(2), trust.ErrHistoryRegressed)
	requireError(t, service.Replay(ctx, installation, event.Head, nil, key), recovery.ErrCheckpoint)
	if len(store.events) != 0 {
		t.Fatal("partial witness applied")
	}
	must(t, service.Replay(ctx, installation, event.Head, []recovery.Checkpoint{event}, key))
	if !slices.Equal(store.events, []recovery.EventKind{recovery.ProviderRevoked}) {
		t.Fatalf("replayed events = %v", store.events)
	}
	if len(store.checkpoints) != 1 || store.checkpoints[0].Head != event.Head {
		t.Fatal("the replayed event was not appended before fencing")
	}
	requireError(t, service.Fence(ctx, installation, false), recovery.ErrRestore)
	completeRecovery(t, service, store, key)
}

func TestBreakGlassRequiresMFAAndReissuance(t *testing.T) {
	ctx := t.Context()
	key, sign := newSigningKey(t)
	state, err := recovery.LockedState(recovery.History{Installation: installation, Generation: 2}, 4)
	must(t, err)
	store := &recoveryStore{state: state}
	unauthorized, err := recovery.New(store, localAuthority{sign: sign, denied: recovery.CheckpointUnavailable})
	must(t, err)
	requireError(t, unauthorized.BreakGlass(ctx, installation, "missing"), recovery.ErrRestore)
	requireError(t, unauthorized.Replay(ctx, installation, recovery.Head{}, nil, key), recovery.ErrCheckpoint)
	requireError(t, unauthorized.BreakGlass(ctx, installation, "missing"), recovery.ErrRestore)
	service, err := recovery.New(store, localAuthority{sign: sign})
	must(t, err)
	requireError(t, service.BreakGlass(ctx, installation, ""), recovery.ErrRestore)
	must(t, service.BreakGlass(ctx, installation, "independent log lost"))
	if !store.state.Emergency || store.emergencyReason == "" {
		t.Fatal("missing durable emergency audit")
	}
	completeRecovery(t, service, store, key)
}

func completeRecovery(t *testing.T, service *recovery.Recovery, store *recoveryStore, key ed25519.PublicKey) {
	t.Helper()
	ctx := t.Context()
	must(t, service.Fence(ctx, installation, true))
	requireError(t, store.state.WriterState().Check(4), trust.ErrDenied)
	requireError(t, store.state.WriterState().Check(5), trust.ErrHistoryRegressed)
	requireError(t, service.Unlock(ctx, installation), recovery.ErrRestore)
	var proof recovery.FenceRequest
	if len(store.proof) <= ed25519.SignatureSize {
		t.Fatal("missing signed transition")
	}
	signature, body := store.proof[:ed25519.SignatureSize], store.proof[ed25519.SignatureSize:]
	must(t, json.Unmarshal(body, &proof))
	if proof.Previous != 4 || proof.Next != 5 || !ed25519.Verify(key, body, signature) {
		t.Fatal("invalid recovery-signed trust transition")
	}
	must(t, service.ConfirmAdministrator(ctx, installation))
	requireError(t, service.ConfirmNodes(ctx, installation), recovery.ErrRestore)
	store.nodesReady = true
	must(t, service.ConfirmNodes(ctx, installation))
	requireError(t, service.ConfirmProviders(ctx, installation), recovery.ErrRestore)
	store.providersReady = true
	must(t, service.ConfirmProviders(ctx, installation))
	must(t, service.Unlock(ctx, installation))
	must(t, store.state.WriterState().Check(5))
	requireError(t, store.state.WriterState().Check(4), trust.ErrDenied)
}

func requireError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func TestReplayDenialsKeepFullGrantKeys(t *testing.T) {
	key, sign := newSigningKey(t)
	history := recovery.History{Installation: installation, Generation: 1}
	state, err := recovery.LockedState(history, 1)
	must(t, err)
	store := &recoveryStore{state: state}
	service, err := recovery.New(store, localAuthority{sign: sign})
	must(t, err)
	var head recovery.Head
	var entries []recovery.Checkpoint
	var expected []recovery.SubjectKey
	for _, vector := range subjectVectors() {
		if vector.event != recovery.RoleRemoved {
			continue
		}
		ref, err := vector.key.Ref()
		must(t, err)
		entry, err := recovery.SignCheckpoint(head, installation, 1, vector.event, ref, now, sign)
		must(t, err)
		entries = append(entries, entry)
		expected = append(expected, vector.key)
		head = entry.Head
	}
	must(t, service.Replay(t.Context(), installation, head, entries, key))
	if !slices.Equal(store.subjects, expected) || !slices.Equal(store.events, []recovery.EventKind{recovery.RoleRemoved, recovery.RoleRemoved}) {
		t.Fatalf("replayed grants = %+v, kinds = %v", store.subjects, store.events)
	}
}
