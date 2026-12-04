package bootstrap

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// submitKubernetes proposes the connector work of one rollout command. The
// signer derives the stage and the expected serving revision again from node
// receipts, so a proposal that disagrees with them is never signed.
func (d productReleaseDispatch) submitKubernetes(ctx context.Context, app rollout.Application, cmd releases.Command, notice ports.DispatchNotice) error {
	token := cmd.Token
	if cmd.Exclusive || token.Resource.ID != cmd.PlacementID {
		return errcode.WORK001
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
		TrustGeneration: notice.TrustGeneration, HolderID: d.holder}
	if !cmd.Restart && token.Phase == releases.Verify {
		return d.verifyKubernetesCandidate(ctx, app, cmd, key)
	}
	if !cmd.Restart && cmd.Retiring.ID != (work.ID{}) && (token.Phase == releases.Drain || token.Phase == releases.Retire) {
		if handled, err := d.store.SettleRevokedRetirement(ctx, app.Scope, app.ID, key, token); handled || err != nil {
			return err
		}
	}
	if !cmd.Restart && (token.Phase == releases.Drain ||
		token.Phase == releases.Retire && cmd.Retiring == (releases.Revision{})) {
		return d.store.SettleKubernetesCommand(ctx, app.Scope, app.ID, key, token)
	}
	return d.issueKubernetes(ctx, app, cmd, key)
}

func (d productReleaseDispatch) issueKubernetes(ctx context.Context, app rollout.Application, cmd releases.Command, key ports.StepKey) error {
	token, scope := cmd.Token, app.Scope.Ref()
	action, stage, revision := connectorCommand(cmd)
	if action == 0 {
		return errcode.WORK001
	}
	selected, restored := connectorSelection(cmd), work.ID{}
	if selected != cmd.Desired {
		restored = selected.ID
	}
	var binding releases.ReceiptBinding
	fence, err := d.store.PrepareKubernetesStep(ctx, key, cmd.PlacementID, restored, action, func(step postgres.KubernetesStep) ([]byte, work.Digest, error) {
		if step.Application != app.ID || step.Project != scope.ProjectID || step.Environment != scope.EnvironmentID ||
			step.Target != token.Target.TargetID || step.Agent != token.Target.AgentID ||
			step.Revision != selected.ID || step.ImageDigest != selected.Digest || !approvedConnectorOrdinal(cmd, step) {
			return nil, work.Digest{}, errcode.WORK001
		}
		raw, digest, err := prepareKubernetesInput(scope.InstallationID, key, step, action, stage, revision, cmd.Ordinal)
		binding = releases.ReceiptBinding{Target: step.Target, Agent: step.Agent, Step: key.Step, Digest: digest, ResourceID: step.Service,
			Generation: work.Generation(step.Generation), RestartOrdinal: cmd.Ordinal}
		return raw, digest, err
	})
	if errors.Is(err, postgres.ErrLeaseBusy) {
		fence, err = d.store.LiveDockerStep(ctx, key)
	}
	if err != nil {
		return err
	}
	if binding.Digest != fence.WorkDigest {
		return errcode.WORK001
	}
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, cmd, binding); err != nil {
		return err
	}
	_, err = d.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	return err
}

func (d productReleaseDispatch) verifyKubernetesCandidate(ctx context.Context, app rollout.Application,
	cmd releases.Command, key ports.StepKey) error {
	step, err := d.store.KubernetesRolloutStep(ctx, key, cmd.PlacementID)
	if err != nil {
		return err
	}
	if step.Application != app.ID || step.Target != cmd.Token.Target.TargetID || step.Agent != cmd.Token.Target.AgentID ||
		step.Revision != cmd.Desired.ID || step.ImageDigest != cmd.Desired.Digest || key.Step == 0 {
		return errcode.WORK001
	}
	if step.Limits.MinReady == 0 {
		return d.store.SettleKubernetesCommand(ctx, app.Scope, app.ID, key, cmd.Token)
	}
	prepared := key
	prepared.Step--
	_, digest, err := prepareKubernetesInput(app.Scope.Ref().InstallationID, prepared, step,
		work.ActionEnsureRevision, runtime.KubernetesPrepare, work.ID{}, 0)
	if err != nil {
		return err
	}
	evidence, err := d.store.CandidateReadiness(ctx, prepared, step.Target, step.Agent)
	if err != nil {
		return err
	}
	want := readyCandidate{
		Operation: work.ID(key.OperationID), Agent: step.Agent, Resource: step.Service, Revision: step.Revision,
		Prepared: prepared.Step, WorkDigest: digest, ImageDigest: step.ImageDigest,
		Generation: work.Generation(step.Generation), Connector: true,
	}
	if _, ready := sustainedReadiness(evidence.Reports, evidence.NodeKey, want, step.Limits.MinReady, time.Now()); ready {
		return d.store.SettleKubernetesCommand(ctx, app.Scope, app.ID, key, cmd.Token)
	}
	if time.Since(evidence.PreparedAt) > step.Limits.MinReady+readinessDeadline {
		return d.settle(ctx, app, cmd, key, releases.Failed)
	}
	return stagePending(2 * time.Second)
}

func connectorCommand(cmd releases.Command) (work.ActionKind, runtime.KubernetesRevisionStage, work.ID) {
	if cmd.Restart {
		if cmd.Token.Phase == releases.Prepare || cmd.Token.Phase == releases.Restore {
			return work.ActionEnsureRevision, runtime.KubernetesRestart, cmd.Desired.ID
		}
		return 0, 0, work.ID{}
	}
	switch cmd.Token.Phase {
	case releases.Prepare:
		return work.ActionEnsureRevision, runtime.KubernetesPrepare, work.ID{}
	case releases.Shift:
		return work.ActionEnsureRevision, runtime.KubernetesShift, cmd.Previous.ID
	case releases.VerifyServing, releases.RestoreSelector:
		return work.ActionEnsureRevision, runtime.KubernetesShift, cmd.Desired.ID
	case releases.Retire:
		return work.ActionRetireRevision, 0, cmd.Retiring.ID
	case releases.Verify, releases.Drain, releases.Restore:
	}
	return 0, 0, work.ID{}
}

// connectorSelection is the revision a connector work describes: the approved
// one, or for a restoration the one the shift replaced.
func connectorSelection(cmd releases.Command) releases.Revision {
	if cmd.Token.Phase == releases.RestoreSelector {
		return cmd.Previous
	}
	return cmd.Desired
}

func approvedConnectorOrdinal(cmd releases.Command, step postgres.KubernetesStep) bool {
	if !cmd.Restart {
		return step.RestartOrdinal == 0
	}
	if cmd.Token.Phase == releases.Restore {
		return cmd.Ordinal == step.PreviousOrdinal && cmd.PreviousOrdinal == step.RestartOrdinal
	}
	return cmd.Ordinal == step.RestartOrdinal && cmd.PreviousOrdinal == step.PreviousOrdinal
}

// prepareKubernetesInput encodes the worker's proposal. For a revision stage,
// revision is the one the selector is expected to hold; for a retirement it is
// the drained revision to remove.
func prepareKubernetesInput(installation work.ID, key ports.StepKey, s postgres.KubernetesStep, action work.ActionKind,
	stage runtime.KubernetesRevisionStage, revision work.ID, ordinal uint64) ([]byte, work.Digest, error) {
	var input agentwire.SignerInput
	var raw []byte
	var err error
	if action == work.ActionRetireRevision {
		input, raw, err = agentwire.PrepareKubernetesRetirement(s.Service, revision, s.Namespace, s.Limits.DrainTimeout)
	} else {
		var spec runtime.KubernetesRevisionSpec
		if spec, err = connectorRevisionSpec(s.Service, s.Revision, s.Repository, s.ImageDigest, s.Port, s.RequiredNodeLabels, stage, revision); err == nil {
			if stage == runtime.KubernetesRestart {
				spec.RestartOrdinal = ordinal
			}
			input, raw, err = agentwire.PrepareKubernetesRevision(spec, s.Namespace)
		}
	}
	if err != nil {
		return nil, work.Digest{}, err
	}
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{OperationID: work.ID(key.OperationID), AgentID: s.Agent, TargetID: s.Target,
				Step: key.Step, ResourceGeneration: work.Generation(s.Generation)},
			InputDigest: input.Digest,
		},
		InstallationID: installation, OrganizationID: key.OrganizationID, ProjectID: s.Project, EnvironmentID: s.Environment,
		ResourceID: s.Service, ClusterTarget: true, Role: work.RoleClusterConnector, Scope: work.ScopeEnvironment, Input: input,
	})
	return raw, env.WorkDigest, err
}
