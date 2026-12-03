package bootstrap

import (
	"context"
	"errors"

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
	token, scope := cmd.Token, app.Scope.Ref()
	// A notice is enqueued for one stage. A late one must not issue the command after it.
	if cmd.Restart || cmd.Exclusive || uint64(notice.Step)+1 != uint64(token.Sequence) || token.Resource.ID != cmd.PlacementID {
		return errcode.WORK001
	}
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID, Step: notice.Step,
		TrustGeneration: notice.TrustGeneration, HolderID: d.holder}
	action, stage, revision := work.ActionEnsureRevision, runtime.KubernetesPrepare, work.ID{}
	switch token.Phase {
	case releases.Prepare:
	case releases.Shift:
		stage, revision = runtime.KubernetesShift, cmd.Previous.ID
	case releases.VerifyServing:
		stage, revision = runtime.KubernetesShift, cmd.Desired.ID
	case releases.Verify, releases.Drain:
		return d.store.SettleKubernetesCommand(ctx, app.Scope, app.ID, key, token)
	case releases.Retire:
		if cmd.Retiring == (releases.Revision{}) {
			return d.store.SettleKubernetesCommand(ctx, app.Scope, app.ID, key, token)
		}
		action, revision = work.ActionRetireRevision, cmd.Retiring.ID
	case releases.RestoreSelector, releases.Restore:
		return errcode.WORK001
	default:
		return errcode.WORK001
	}
	var binding releases.ReceiptBinding
	fence, err := d.store.PrepareKubernetesStep(ctx, key, cmd.PlacementID, action, func(step postgres.KubernetesStep) ([]byte, work.Digest, error) {
		if step.Application != app.ID || step.Project != scope.ProjectID || step.Environment != scope.EnvironmentID ||
			step.Target != token.Target.TargetID || step.Agent != token.Target.AgentID ||
			step.Revision != cmd.Desired.ID || step.ImageDigest != cmd.Desired.Digest {
			return nil, work.Digest{}, errcode.WORK001
		}
		raw, digest, err := prepareKubernetesInput(scope.InstallationID, key, step, action, stage, revision)
		binding = releases.ReceiptBinding{Step: key.Step, Digest: digest, ResourceID: step.Service,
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
	if err := d.store.BindRolloutReceipt(ctx, app.Scope, app.ID, token, binding); err != nil {
		return err
	}
	_, err = d.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: fence})
	return err
}

// prepareKubernetesInput encodes the worker's proposal. For a revision stage,
// revision is the one the selector is expected to hold; for a retirement it is
// the drained revision to remove.
func prepareKubernetesInput(installation work.ID, key ports.StepKey, s postgres.KubernetesStep, action work.ActionKind,
	stage runtime.KubernetesRevisionStage, revision work.ID) ([]byte, work.Digest, error) {
	var input agentwire.SignerInput
	var raw []byte
	var err error
	if action == work.ActionRetireRevision {
		input, raw, err = agentwire.PrepareKubernetesRetirement(s.Service, revision, s.Namespace)
	} else {
		var spec runtime.KubernetesRevisionSpec
		if spec, err = connectorRevisionSpec(s.Service, s.Revision, s.Repository, s.ImageDigest, s.Port, stage, revision); err == nil {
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
