package bootstrap

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

// receiptScope names the work a retained node report must have settled.
type receiptScope struct {
	Installation, Organization, Project, Environment, Resource, Target, Agent work.ID
	Role                                                                      work.AgentRole
	Cluster                                                                   bool
}

// settledReceipt returns a retained terminal node report once one of the keys
// signed it and the work digest recomputed from the retained input matches.
// A completion names the resource it observed. A rejection can omit that
// resource, in which case the recomputed digest alone ties it to the work.
func settledReceipt(scope receiptScope, keys [][ed25519.PublicKeySize]byte, input, signingBytes, signature []byte) (*agentwire.Receipt, bool) {
	r, err := agentwire.DecodeCommittedReceipt(signingBytes, signature)
	signed := func(key [ed25519.PublicKeySize]byte) bool { return ed25519.Verify(key[:], signingBytes, signature) }
	if err != nil || !slices.ContainsFunc(keys, signed) || r.ResourceGeneration == 0 || r.ResourceFence == 0 ||
		r.AgentId != scope.Agent.String() || r.ReportProof.AgentId != r.AgentId || r.TargetId != scope.Target.String() {
		return nil, false
	}
	switch r.ReceiptPhase {
	case agentwire.Completed:
		if r.ObservedGeneration != r.ResourceGeneration || !slices.Equal(r.ResourceIds, []string{scope.Resource.String()}) {
			return nil, false
		}
	case agentwire.Rejected:
		namedEdgeRoute := scope.Role == work.RoleEdge && slices.Equal(r.ResourceIds, []string{scope.Resource.String()})
		if r.ObservedGeneration != 0 || len(r.ResourceIds) != 0 && !namedEdgeRoute {
			return nil, false
		}
	case agentwire.UnspecifiedReceipt, agentwire.Accepted, agentwire.ResultUnknown:
		return nil, false
	default:
		return nil, false
	}
	parsed, err := agentwire.DecodeSignerInput(input)
	operation, parseErr := work.ParseID(r.OperationId)
	if err != nil || parseErr != nil {
		return nil, false
	}
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{WorkAttempt: agentwire.WorkAttempt{
			OperationID: operation, AgentID: scope.Agent, TargetID: scope.Target, Step: work.StepNumber(r.Step),
			ResourceGeneration: work.Generation(r.ResourceGeneration),
		}, InputDigest: parsed.Digest},
		InstallationID: scope.Installation, OrganizationID: scope.Organization, ProjectID: scope.Project,
		EnvironmentID: scope.Environment, ResourceID: scope.Resource, ClusterTarget: scope.Cluster,
		Role: scope.Role, Scope: work.ScopeEnvironment, Input: parsed,
	})
	if err != nil || !bytes.Equal(env.WorkDigest[:], r.WorkDigest) {
		return nil, false
	}
	return r, true
}

// succeeded tells a completion that took effect from one that reports a failure code.
func succeeded(r *agentwire.Receipt) bool {
	return r.ReceiptPhase == agentwire.Completed && r.Code == ""
}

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

// verifyPriorWork restores a successful step from a receipt the node signed for the step's
// resource below its fence, with the work digest recomputed from the input kept with it.
func verifyPriorWork(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte, prior postgres.RestartReceipt) (priorWork, bool) {
	return verifyCompletedWork(installation, step, [][ed25519.PublicKeySize]byte{publicKey}, prior, work.RoleWorkload)
}

func verifyCompletedWork(installation work.ID, step postgres.ManagedStepEvidence, keys [][ed25519.PublicKeySize]byte,
	prior postgres.RestartReceipt, role work.AgentRole) (priorWork, bool) {
	return verifyFinishedWork(installation, step, keys, prior, role, succeeded)
}

// verifyPreparedWork accepts a completion with or without a failure code. A
// discard retires what a failed Prepare may have left on the node.
func verifyPreparedWork(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte,
	prior postgres.RestartReceipt) (priorWork, bool) {
	return verifyFinishedWork(installation, step, [][ed25519.PublicKeySize]byte{publicKey}, prior, work.RoleWorkload,
		func(r *agentwire.Receipt) bool { return r.ReceiptPhase == agentwire.Completed })
}

func verifyFinishedWork(installation work.ID, step postgres.ManagedStepEvidence, keys [][ed25519.PublicKeySize]byte,
	prior postgres.RestartReceipt, role work.AgentRole, accepts func(*agentwire.Receipt) bool) (priorWork, bool) {
	r, ok := settledReceipt(receiptScope{
		Installation: installation, Organization: step.Lease.Key.OrganizationID, Project: step.Project, Environment: step.Environment,
		Resource: step.Resource, Target: step.Target, Agent: step.Agent, Role: role,
	}, keys, prior.Input, prior.SigningBytes, prior.Signature)
	if !ok || !accepts(r) || r.ResourceFence >= step.Fence ||
		r.EnrollmentGeneration != step.Enrollment || r.TrustGeneration != uint64(step.Lease.Key.TrustGeneration) {
		return priorWork{}, false
	}
	raw, err := agentwire.DecodeEnvelopeInput(prior.Input)
	if err != nil {
		return priorWork{}, false
	}
	operation, err := work.ParseID(r.OperationId)
	if err != nil {
		return priorWork{}, false
	}
	return priorWork{Operation: operation, Step: work.StepNumber(r.Step), WorkDigest: work.Digest(r.WorkDigest), Input: raw,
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

func matchesDockerPreparedStep(evidence postgres.ManagedStepEvidence, step work.StepNumber) bool {
	prepareSteps := postgres.DockerPreparedSteps(evidence.LogicalStep-work.StepNumber(evidence.Stage), evidence.PullVersion)
	return slices.ContainsFunc(prepareSteps, func(approved int32) bool { return int64(approved) == int64(step) })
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
	if !ok || prepared.Operation != work.ID(step.Lease.Key.OperationID) || !matchesDockerPreparedStep(step, prepared.Step) ||
		!ensuresRevision(prepared, step, step.RestartOrdinal) ||
		!bytes.Equal(prepared.Input.GetEnsureRevision().GetImage().GetDigest(), step.ImageDigest[:]) {
		return retiredInstance{}, false
	}
	candidate := readyCandidate{
		Operation: prepared.Operation, Agent: step.Agent, Resource: step.Resource, Revision: step.Revision, Prepared: prepared.Step,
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
