package bootstrap

import (
	"bytes"
	"crypto/ed25519"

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

func matchesRestartReceipt(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte, prior postgres.RestartReceipt) bool {
	r, err := agentwire.DecodeCommittedReceipt(prior.SigningBytes, prior.Signature)
	if err != nil || !ed25519.Verify(publicKey[:], prior.SigningBytes, prior.Signature) ||
		r.ReceiptPhase != agentwire.Completed || r.Code != "" || r.ResourceGeneration == 0 || r.ObservedGeneration != r.ResourceGeneration ||
		r.ResourceFence == 0 || r.ResourceFence >= step.Fence || len(r.ResourceIds) != 1 || r.ResourceIds[0] != step.Resource.String() ||
		r.AgentId != step.Agent.String() || r.ReportProof.AgentId != r.AgentId || r.TargetId != step.Target.String() ||
		r.EnrollmentGeneration != step.Enrollment || r.TrustGeneration != uint64(step.Lease.Key.TrustGeneration) {
		return false
	}
	raw, err := agentwire.DecodeEnvelopeInput(prior.Input)
	if err != nil {
		return false
	}
	revision := raw.GetEnsureRevision()
	if revision.GetApplicationId() != step.Application.String() || revision.GetPlacementId() != step.Placement.String() ||
		revision.GetServiceId() != step.Service.String() || revision.GetRevisionId() != step.Revision.String() ||
		revision.GetRestartOrdinal() != step.PreviousOrdinal {
		return false
	}
	input, err := agentwire.DecodeSignerInput(prior.Input)
	operation, parseErr := work.ParseID(r.OperationId)
	if err != nil || parseErr != nil {
		return false
	}
	env, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		WorkAuthorization: agentwire.WorkAuthorization{WorkAttempt: agentwire.WorkAttempt{
			OperationID: operation, AgentID: step.Agent, TargetID: step.Target, Step: work.StepNumber(r.Step),
			ResourceGeneration: work.Generation(r.ResourceGeneration),
		}, InputDigest: input.Digest},
		InstallationID: installation, OrganizationID: step.Lease.Key.OrganizationID, ProjectID: step.Project,
		EnvironmentID: step.Environment, ResourceID: step.Resource, Role: work.RoleWorkload, Scope: work.ScopeEnvironment, Input: input,
	})
	return err == nil && bytes.Equal(env.WorkDigest[:], r.WorkDigest)
}
