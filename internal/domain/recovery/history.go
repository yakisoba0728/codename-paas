package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

var ErrHistory = errors.New("invalid recovery history evidence")

type OrganizationFloor struct {
	Revocations, Accepted uint64
}

type History struct {
	Installation  work.ID
	Generation    work.Generation
	Organizations map[work.ID]OrganizationFloor
	Checkpoint    Head
}

func (h History) valid() bool {
	if h.Installation == (work.ID{}) || h.Generation == 0 || h.Generation > math.MaxInt64 ||
		!h.Checkpoint.valid() || h.Checkpoint.Generation > h.Generation {
		return false
	}
	for org, floor := range h.Organizations {
		if org == (work.ID{}) || floor.Revocations > math.MaxInt64 || floor.Accepted > math.MaxInt64 {
			return false
		}
	}
	return true
}

type WatermarkFiles interface {
	Read(context.Context, string) ([]byte, error)
	Update(context.Context, string, func([]byte) ([]byte, error)) error
}

// RecordCommitted is called after the database commits and before publishing acknowledgement.
func RecordCommitted(ctx context.Context, files WatermarkFiles, role string, committed History) error {
	if !committed.valid() {
		return ErrHistory
	}
	return files.Update(ctx, role, func(raw []byte) ([]byte, error) {
		prior, err := decodeHistory(raw, committed.Installation)
		if err != nil {
			return nil, err
		}
		next := committed
		if prior.Generation > committed.Generation {
			return nil, trust.ErrHistoryRegressed
		}
		if prior.Generation == committed.Generation {
			next.Organizations = map[work.ID]OrganizationFloor{}
			maps.Copy(next.Organizations, prior.Organizations)
			for id, floor := range committed.Organizations {
				old := next.Organizations[id]
				next.Organizations[id] = OrganizationFloor{max(old.Revocations, floor.Revocations), max(old.Accepted, floor.Accepted)}
			}
		}
		if prior.Checkpoint.Sequence == committed.Checkpoint.Sequence && prior.Checkpoint != committed.Checkpoint {
			return nil, ErrHistory
		}
		if prior.Checkpoint.Sequence > committed.Checkpoint.Sequence {
			next.Checkpoint = prior.Checkpoint
		}
		return json.Marshal(next)
	})
}

func decodeHistory(raw []byte, installation work.ID) (History, error) {
	if raw == nil {
		return History{}, nil
	}
	var history History
	if json.Unmarshal(raw, &history) != nil || !history.valid() || history.Installation != installation {
		return History{}, ErrHistory
	}
	return history, nil
}

type HistorySource string

const (
	LocalWatermark        HistorySource = "local-watermark"
	IndependentCheckpoint HistorySource = "independent-checkpoint"
	AgentHello            HistorySource = "agent-hello"
)

type Regression struct {
	Installation   work.ID
	Source         HistorySource
	EvidenceDigest work.Digest
}

// CheckHistory runs before a role can resume effects on a reconnected database.
func CheckHistory(ctx context.Context, files WatermarkFiles, role string, current History, witness Head) (Regression, error) {
	if !current.valid() || !witness.valid() {
		return Regression{}, ErrHistory
	}
	raw, err := files.Read(ctx, role)
	if err != nil {
		return Regression{}, err
	}
	prior, err := decodeHistory(raw, current.Installation)
	if err != nil {
		return Regression{}, err
	}
	if current.behind(prior) {
		return Regression{Installation: current.Installation, Source: LocalWatermark}, trust.ErrHistoryRegressed
	}
	if current.Checkpoint.behind(witness) {
		return Regression{Installation: current.Installation, Source: IndependentCheckpoint, EvidenceDigest: witness.Digest}, trust.ErrHistoryRegressed
	}
	return Regression{}, nil
}

func (current History) behind(prior History) bool {
	if current.Generation < prior.Generation || current.Checkpoint.behind(prior.Checkpoint) {
		return true
	}
	if current.Generation == prior.Generation {
		for org, prior := range prior.Organizations {
			if floor := current.Organizations[org]; floor.Revocations < prior.Revocations || floor.Accepted < prior.Accepted {
				return true
			}
		}
	}
	return false
}

func (h Head) behind(floor Head) bool {
	return h.Sequence < floor.Sequence || h.Generation < floor.Generation ||
		(h.Sequence == floor.Sequence && h.Digest != floor.Digest)
}

type SignerHold interface {
	HoldHistoryRegression(context.Context, Regression, model.PhaseChange) error
}

// HoldDetected is the signer entry point. Agent evidence must come from the existing Journal authority.
func HoldDetected(ctx context.Context, signer SignerHold, evidence Regression) error {
	if !evidence.Valid() {
		return ErrHistory
	}
	return signer.HoldHistoryRegression(ctx, evidence, model.PhaseChange{
		Phase: model.OperationHeld, Reason: model.ReasonCPHistoryRegressed,
	})
}

func (r Regression) Valid() bool {
	if r.Installation == (work.ID{}) {
		return false
	}
	switch r.Source {
	case LocalWatermark:
		return true
	case IndependentCheckpoint, AgentHello:
		return r.EvidenceDigest != (work.Digest{})
	default:
		return false
	}
}
