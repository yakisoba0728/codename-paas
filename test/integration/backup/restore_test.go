package backup_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/domain/trust"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

var operator = work.ID{9, 8, 7}

type recoveryStore struct {
	state                      recovery.State
	events                     []recovery.EventKind
	proof                      []byte
	nodesReady, providersReady bool
	hold                       model.PhaseChange
	emergencyReason            string
}

func (r *recoveryStore) InRecovery(ctx context.Context, _ work.ID, run func(context.Context, recovery.Tx, recovery.State) error) error {
	tx := *r
	tx.events = slices.Clone(tx.events)
	if err := run(ctx, &tx, r.state); err != nil {
		return err
	}
	*r = tx
	return nil
}

func (r *recoveryStore) ApplyCheckpoint(_ context.Context, entry recovery.Checkpoint) error {
	r.events = append(r.events, entry.Kind)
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
	manifest := work.Digest{42}
	transition := &agentv1.TrustTransition{
		InstallationId: req.Installation.String(), PreviousGeneration: uint64(req.Previous), TrustGeneration: uint64(req.Next),
		TrustManifestDigest: manifest[:], KeyId: "recovery-key",
	}
	input, err := workcodec.SigningInput(transition)
	if err != nil {
		return nil, err
	}
	transition.Signature, err = l.sign(input)
	if err != nil {
		return nil, err
	}
	return workcodec.Canonical(transition)
}

func TestRecoveryFencesOldGenerationAfterCheckpointReplay(t *testing.T) {
	ctx := t.Context()
	key, sign := newSigningKey(t)
	genesis, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, installation, now, sign)
	must(t, err)
	event, err := recovery.SignCheckpoint(genesis.Head, installation, 2, recovery.ProviderRevoked, operator, now, sign)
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
	var proof agentv1.TrustTransition
	must(t, workcodec.Decode(store.proof, &proof))
	input, err := workcodec.SigningInput(&proof)
	must(t, err)
	if proof.PreviousGeneration != 4 || proof.TrustGeneration != 5 || !ed25519.Verify(key, input, proof.Signature) {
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
