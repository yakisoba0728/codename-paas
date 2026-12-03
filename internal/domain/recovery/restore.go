package recovery

import (
	"context"
	"crypto/ed25519"
	"errors"
	"math"
	"strings"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrRestore = errors.New("recovery step or authorization denied")

type Stage uint8

const (
	AwaitingCheckpoint Stage = iota + 1
	CheckpointUnavailable
	AwaitingFence
	AwaitingAdministrator
	AwaitingNodes
	AwaitingProviders
	AwaitingUnlock
	Unlocked
)

type State struct {
	Installation      work.ID
	Stage             Stage
	Generation, Floor work.Generation
	Checkpoint        Head
	Emergency         bool
}

func (s State) WriterState() trust.InstallState {
	return trust.InstallState{Writer: trust.Recovery, Generation: s.Generation, Held: s.Stage != Unlocked}
}

type FenceRequest struct {
	Installation   work.ID
	Previous, Next work.Generation
	Operator       work.ID
}

type LocalAuthority interface {
	// Authorize checks the local root peer and consumes the appropriate operator proof.
	// Emergency authorization also verifies operator MFA and recovery key possession.
	Authorize(context.Context, work.ID, Stage) (work.ID, error)
	// SignTransition provisions fresh CA and work keys and returns the canonical
	// recovery-signed TrustTransition binding them to the requested generation.
	SignTransition(context.Context, FenceRequest) ([]byte, error)
}

// The store locks the installation and commits steps and their audit evidence
// together. Each action is retriable if the transaction rolls back.
type Store interface {
	InRecovery(context.Context, work.ID, func(context.Context, Tx, State) error) error
}

type Tx interface {
	// ReapplyDenial uses the full subject key, revokes the entire grant for a
	// role removal, and audits a missing row without creating it.
	ReapplyDenial(context.Context, Checkpoint, SubjectKey) error
	PrepareEmergency(context.Context, work.ID, string) error
	InstallFence(context.Context, FenceRequest, []byte) error
	ConfirmAdministrator(context.Context, work.ID) error
	VerifyNodeReissuance(context.Context, work.Generation) error
	VerifyProviderReissuance(context.Context, work.Generation, bool) error
	SaveRecoveryState(context.Context, State) error
}

type Recovery struct {
	store     Store
	authority LocalAuthority
}

func New(store Store, authority LocalAuthority) (*Recovery, error) {
	if store == nil || authority == nil {
		return nil, ErrRestore
	}
	return &Recovery{store: store, authority: authority}, nil
}

// LockedState is persisted by local restore wiring before it publishes the restored database.
func LockedState(restored History, highestObserved work.Generation) (State, error) {
	if !restored.valid() || highestObserved > math.MaxInt64 {
		return State{}, ErrRestore
	}
	return State{
		Installation: restored.Installation, Stage: AwaitingCheckpoint, Generation: restored.Generation,
		Floor: max(highestObserved, restored.Generation), Checkpoint: restored.Checkpoint,
	}, nil
}

func (r *Recovery) Replay(ctx context.Context, installation work.ID, expected Head, entries []Checkpoint, key ed25519.PublicKey) error {
	var verification error
	err := r.step(ctx, installation, AwaitingCheckpoint, AwaitingFence, func(ctx context.Context, tx Tx, state *State) error {
		if err := VerifyChain(installation, state.Checkpoint, expected, entries, key); err != nil {
			verification = err
			state.Stage = CheckpointUnavailable
			return nil
		}
		for _, entry := range entries {
			if entry.Kind == TrustAdvanced {
				continue
			}
			subject, err := ParseSubjectRef(string(entry.Subject))
			if err != nil {
				return err
			}
			if err := tx.ReapplyDenial(ctx, entry, subject); err != nil {
				return err
			}
		}
		state.Checkpoint = expected
		state.Floor = max(state.Floor, expected.Generation)
		return nil
	})
	return errors.Join(err, verification)
}

func (r *Recovery) BreakGlass(ctx context.Context, installation work.ID, reason string) error {
	if strings.TrimSpace(reason) == "" || len(reason) > 512 {
		return ErrRestore
	}
	return r.step(ctx, installation, CheckpointUnavailable, AwaitingFence, func(ctx context.Context, tx Tx, state *State) error {
		operator, err := r.authorize(ctx, installation, CheckpointUnavailable)
		if err != nil {
			return err
		}
		state.Emergency = true
		return tx.PrepareEmergency(ctx, operator, reason)
	})
}

func (r *Recovery) Fence(ctx context.Context, installation work.ID, previousCPStopped bool) error {
	if !previousCPStopped {
		return ErrRestore
	}
	return r.step(ctx, installation, AwaitingFence, AwaitingAdministrator, func(ctx context.Context, tx Tx, state *State) error {
		if state.Floor >= math.MaxInt64 {
			return ErrRestore
		}
		operator, err := r.authorize(ctx, installation, AwaitingFence)
		if err != nil {
			return err
		}
		request := FenceRequest{Installation: installation, Previous: state.Floor, Next: state.Floor + 1, Operator: operator}
		proof, err := r.authority.SignTransition(ctx, request)
		if err != nil {
			return err
		}
		if len(proof) == 0 {
			return ErrRestore
		}
		// The fence invalidates all previously issued sessions, tokens and work before reapproval.
		state.Generation = request.Next
		state.Floor = request.Next
		return tx.InstallFence(ctx, request, proof)
	})
}

func (r *Recovery) ConfirmAdministrator(ctx context.Context, installation work.ID) error {
	return r.step(ctx, installation, AwaitingAdministrator, AwaitingNodes, func(ctx context.Context, tx Tx, _ *State) error {
		operator, err := r.authorize(ctx, installation, AwaitingAdministrator)
		if err != nil {
			return err
		}
		return tx.ConfirmAdministrator(ctx, operator)
	})
}

func (r *Recovery) ConfirmNodes(ctx context.Context, installation work.ID) error {
	return r.step(ctx, installation, AwaitingNodes, AwaitingProviders, func(ctx context.Context, tx Tx, state *State) error {
		return tx.VerifyNodeReissuance(ctx, state.Generation)
	})
}

func (r *Recovery) ConfirmProviders(ctx context.Context, installation work.ID) error {
	return r.step(ctx, installation, AwaitingProviders, AwaitingUnlock, func(ctx context.Context, tx Tx, state *State) error {
		return tx.VerifyProviderReissuance(ctx, state.Generation, state.Emergency)
	})
}

func (r *Recovery) Unlock(ctx context.Context, installation work.ID) error {
	return r.step(ctx, installation, AwaitingUnlock, Unlocked, func(ctx context.Context, _ Tx, _ *State) error {
		_, err := r.authorize(ctx, installation, AwaitingUnlock)
		return err
	})
}

func (r *Recovery) authorize(ctx context.Context, installation work.ID, stage Stage) (work.ID, error) {
	operator, err := r.authority.Authorize(ctx, installation, stage)
	if err != nil {
		return work.ID{}, err
	}
	if operator == (work.ID{}) {
		return work.ID{}, ErrRestore
	}
	return operator, nil
}

func (r *Recovery) step(ctx context.Context, installation work.ID, from, to Stage,
	action func(context.Context, Tx, *State) error) error {
	return r.store.InRecovery(ctx, installation, func(ctx context.Context, tx Tx, current State) error {
		if installation == (work.ID{}) || current.Installation != installation || (current.Stage != from && (from != AwaitingCheckpoint || current.Stage != CheckpointUnavailable)) ||
			current.Generation == 0 || current.Floor < current.Generation || current.Floor > math.MaxInt64 {
			return ErrRestore
		}
		current.Stage = to
		if err := action(ctx, tx, &current); err != nil {
			return err
		}
		return tx.SaveRecoveryState(ctx, current)
	})
}
