package bootstrap

import (
	"bytes"
	"crypto/ed25519"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// sameRevisionPlacement selects the signed revision inputs that placed the step's revision on its placement.
func sameRevisionPlacement(step postgres.ManagedStepEvidence) func([]byte) bool {
	return func(input []byte) bool {
		raw, err := agentwire.DecodeEnvelopeInput(input)
		revision := raw.GetEnsureRevision()
		return err == nil && revision.GetPlacementId() == step.Placement.String() && revision.GetRevisionId() == step.Revision.String()
	}
}

// priorWork is a completed step restored from the receipt its node signed.
type priorWork struct {
	Operation                   work.ID
	Step                        work.StepNumber
	WorkDigest                  work.Digest
	Generation, Fence, Sequence uint64
	Input                       *agentwire.WorkInput
}

// verifyPriorWork checks a stored receipt against the node key and against the work digest
// of the input kept with it. The receipt must be for the step's resource, below its fence.
func verifyPriorWork(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte, prior postgres.RestartReceipt) (priorWork, bool) {
	return verifyCompletedWork(installation, step, publicKey, prior, work.RoleWorkload)
}

func verifyCompletedWork(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	prior postgres.RestartReceipt, role work.AgentRole) (priorWork, bool) {
	r, err := agentwire.DecodeCommittedReceipt(prior.SigningBytes, prior.Signature)
	if err != nil || !ed25519.Verify(publicKey[:], prior.SigningBytes, prior.Signature) ||
		r.ReceiptPhase != agentwire.Completed || r.Code != "" || r.ResourceGeneration == 0 || r.ObservedGeneration != r.ResourceGeneration ||
		r.ResourceFence == 0 || r.ResourceFence >= step.Fence || len(r.ResourceIds) != 1 || r.ResourceIds[0] != step.Resource.String() ||
		r.AgentId != step.Agent.String() || r.ReportProof.AgentId != r.AgentId || r.TargetId != step.Target.String() ||
		r.EnrollmentGeneration != step.Enrollment || r.TrustGeneration != uint64(step.Lease.Key.TrustGeneration) {
		return priorWork{}, false
	}
	raw, err := agentwire.DecodeEnvelopeInput(prior.Input)
	if err != nil {
		return priorWork{}, false
	}
	input, err := agentwire.DecodeSignerInput(prior.Input)
	operation, parseErr := work.ParseID(r.OperationId)
	if err != nil || parseErr != nil {
		return priorWork{}, false
	}
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{WorkAttempt: agentwire.WorkAttempt{
			OperationID: operation, AgentID: step.Agent, TargetID: step.Target, Step: work.StepNumber(r.Step),
			ResourceGeneration: work.Generation(r.ResourceGeneration),
		}, InputDigest: input.Digest},
		InstallationID: installation, OrganizationID: step.Lease.Key.OrganizationID, ProjectID: step.Project,
		EnvironmentID: step.Environment, ResourceID: step.Resource, Role: role, Scope: work.ScopeEnvironment, Input: input,
	})
	if err != nil || !bytes.Equal(env.WorkDigest[:], r.WorkDigest) {
		return priorWork{}, false
	}
	return priorWork{Operation: operation, Step: work.StepNumber(r.Step), WorkDigest: env.WorkDigest, Input: raw,
		Generation: r.ResourceGeneration, Fence: r.ResourceFence, Sequence: r.Sequence}, true
}

func matchesRestartReceipt(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte, prior postgres.RestartReceipt) bool {
	done, ok := verifyPriorWork(installation, step, publicKey, prior)
	return ok && ensuresRevision(done, step, step.PreviousOrdinal)
}

func ensuresRevision(done priorWork, step postgres.ManagedStepEvidence, ordinal uint64) bool {
	revision := done.Input.GetEnsureRevision()
	return revision.GetApplicationId() == step.Application.String() && revision.GetPlacementId() == step.Placement.String() &&
		revision.GetServiceId() == step.Service.String() && revision.GetRevisionId() == step.Revision.String() &&
		revision.GetRestartOrdinal() == ordinal
}

// drainEvidence decides which previous instance a drain may retire. Every fact comes from a
// receipt or readiness report the workload node signed: the candidate was prepared by this
// operation and is ready for the approved window, and the proposed instance was started by an
// earlier operation and has not been retired since.
func drainEvidence(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	receipts []postgres.RestartReceipt, reports []postgres.ReadinessReport, now time.Time) (retiredInstance, bool) {
	target, err := proposedRetirement(step.Input)
	if err != nil || len(receipts) == 0 ||
		(step.Action == "planAppRestart" && target != (retiredInstance{Revision: step.Revision, Ordinal: step.PreviousOrdinal})) ||
		target == (retiredInstance{Revision: step.Revision, Ordinal: step.RestartOrdinal}) {
		return retiredInstance{}, false
	}
	prepared, ok := verifyPriorWork(installation, step, publicKey, receipts[0])
	prepareStep := postgres.RolloutStep(step.Lease.Key.Step, postgres.StagePrepare)
	if !ok || prepared.Operation != work.ID(step.Lease.Key.OperationID) || prepared.Step != prepareStep ||
		!ensuresRevision(prepared, step, step.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), step.ImageDigest[:]) {
		return retiredInstance{}, false
	}
	candidate := readyCandidate{
		Operation: prepared.Operation, Agent: step.Agent, Resource: step.Resource, Revision: step.Revision, Prepared: prepareStep,
		WorkDigest: prepared.WorkDigest, ImageDigest: step.ImageDigest, Generation: work.Generation(step.Generation),
		RestartOrdinal: step.RestartOrdinal,
	}
	if _, ready := sustainedReadiness(reports, publicKey, candidate, step.Limits.MinReady, now); !ready {
		return retiredInstance{}, false
	}
	retired := map[retiredInstance]bool{}
	for _, stored := range receipts[1:] {
		done, ok := verifyPriorWork(installation, step, publicKey, stored)
		if !ok || done.Operation == prepared.Operation {
			return retiredInstance{}, false
		}
		if gone := done.Input.GetRetireRevision(); gone != nil {
			if id, err := work.ParseID(gone.GetRevisionId()); err == nil {
				retired[retiredInstance{Revision: id, Ordinal: gone.GetRestartOrdinal()}] = true
			}
			continue
		}
		started := done.Input.GetEnsureRevision()
		if started.GetRevisionId() != target.Revision.String() || started.GetRestartOrdinal() != target.Ordinal {
			continue
		}
		return target, !retired[target] && started.GetApplicationId() == step.Application.String() &&
			started.GetServiceId() == step.Service.String()
	}
	return retiredInstance{}, false
}

// proposedRetirement reads the instance a stored retirement input names.
func proposedRetirement(input []byte) (retiredInstance, error) {
	proposed, err := agentwire.DecodeEnvelopeInput(input)
	if err != nil {
		return retiredInstance{}, err
	}
	retire := proposed.GetRetireRevision()
	revision, err := work.ParseID(retire.GetRevisionId())
	return retiredInstance{Revision: revision, Ordinal: retire.GetRestartOrdinal()}, err
}
