package bootstrap

import (
	"bytes"
	"crypto/ed25519"
	"slices"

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
// A completion names the resource it observed. A rejection names none, so the
// recomputed digest alone ties it to the resource.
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
		if r.ObservedGeneration != 0 || len(r.ResourceIds) != 0 {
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

func matchesRestartReceipt(installation work.ID, step postgres.ManagedStepEvidence, publicKey [32]byte, prior postgres.RestartReceipt) bool {
	r, ok := settledReceipt(receiptScope{
		Installation: installation, Organization: step.Lease.Key.OrganizationID, Project: step.Project, Environment: step.Environment,
		Resource: step.Resource, Target: step.Target, Agent: step.Agent, Role: work.RoleWorkload,
	}, [][ed25519.PublicKeySize]byte{publicKey}, prior.Input, prior.SigningBytes, prior.Signature)
	if !ok || !succeeded(r) || r.ResourceFence >= step.Fence ||
		r.EnrollmentGeneration != step.Enrollment || r.TrustGeneration != uint64(step.Lease.Key.TrustGeneration) {
		return false
	}
	raw, err := agentwire.DecodeEnvelopeInput(prior.Input)
	if err != nil {
		return false
	}
	revision := raw.GetEnsureRevision()
	return revision.GetApplicationId() == step.Application.String() && revision.GetPlacementId() == step.Placement.String() &&
		revision.GetServiceId() == step.Service.String() && revision.GetRevisionId() == step.Revision.String() &&
		revision.GetRestartOrdinal() == step.PreviousOrdinal
}
