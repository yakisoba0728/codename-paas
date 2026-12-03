package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/releases"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

type prepareRolloutReceipt struct {
	app      work.ID
	position sqlgen.ReadRolloutCheckpointParams
	state    releases.State
}

func (tx *tenantTx) lockPrepareRolloutReceipt(ctx context.Context, key ports.StepKey) (*prepareRolloutReceipt, error) {
	if key.Step != 0 {
		return nil, nil
	}
	ref := tx.session.Scope().Ref()
	row, err := tx.queries.ReadProductRolloutApplication(ctx, sqlgen.ReadProductRolloutApplicationParams{
		OrgID: tx.org(), ID: postgresID(work.ID(key.OperationID)), InstallationID: postgresID(ref.InstallationID),
		TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, databaseError("could not match a receipt to its rollout", err)
	}

	// Acquire the application lock before the operation lock, as in UpdateRollout.
	ref.ProjectID, ref.EnvironmentID = row.ProjectID.Bytes, row.EnvironmentID.Bytes
	receipt := &prepareRolloutReceipt{app: row.SubjectID.Bytes, position: rolloutPosition(ref, row.SubjectID.Bytes)}
	receipt.state, err = tx.readRollout(ctx, receipt.position)
	if err != nil || receipt.state.Run == nil || receipt.state.Run.Plan.OperationID != work.ID(key.OperationID) {
		return nil, err
	}
	return receipt, nil
}

func (release *prepareRolloutReceipt) finish(ctx context.Context, tx *tenantTx, fence ports.LeaseFence,
	receipt ports.StepReceipt, target, agent work.ID) error {
	result, err := release.prepareResult(fence, receipt, target, agent, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := release.state.Record(result); err != nil {
		return err
	}
	state, err := json.Marshal(release.state)
	if err != nil {
		return err
	}
	if err := clearStepLease(ctx, tx.queries, fence, result.Effect != releases.Unknown); err != nil {
		return err
	}
	return tx.writeRollout(ctx, release.position, release.app, release.state, state)
}

func (release *prepareRolloutReceipt) prepareResult(fence ports.LeaseFence, receipt ports.StepReceipt,
	target, agent work.ID, committedAt time.Time) (releases.Result, error) {
	cmd := release.state.Run.Current
	if cmd == nil || cmd.Restart || cmd.Token.Sequence != 1 || cmd.Token.Phase != releases.Prepare ||
		cmd.Token.OperationID != work.ID(fence.Key.OperationID) || fence.Key.Step != 0 ||
		cmd.Token.Target != (work.TargetRef{Kind: work.RuntimeDocker, TargetID: target, AgentID: agent}) ||
		receipt.Result.Resource.ID != release.app || receipt.WorkDigest != fence.WorkDigest {
		return releases.Result{}, errcode.AGENT003
	}
	var effect releases.Effect
	switch receipt.Result.Outcome {
	case runtime.OutcomeObserved:
		effect = releases.Succeeded
	case runtime.OutcomeRejected:
		effect = releases.Failed
	case runtime.OutcomeUnknown:
		effect = releases.Unknown
	default:
		return releases.Result{}, errcode.AGENT003
	}
	return releases.Result{Token: cmd.Token, Effect: effect, ObservedAt: committedAt}, nil
}
