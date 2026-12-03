package bootstrap

import (
	"context"
	"crypto/ed25519"
	"slices"

	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (a agentAuthorityTx) pendingBuilderWork(evidence postgres.PendingBuildEvidence) ([]byte, error) {
	row, intent := evidence.Receipt, evidence.Intent
	if !a.now.Before(intent.Expires) {
		return nil, cpipc.ErrDenied
	}
	envelope, _, err := a.verifySignedBuilderEnvelope(row, intent)
	if err != nil {
		return nil, err
	}
	return envelope.EncodeSigned(intent.Nonce, intent.Signature)
}

func (a agentAuthorityTx) recordBuilderTerminal(ctx context.Context, row postgres.CommittedNodeReceipt, receipt *agentwire.Receipt) error {
	intent, err := a.tx.SignedBuildIntent(ctx, row)
	if err != nil {
		return err
	}
	_, input, err := a.verifySignedBuilderEnvelope(row, intent)
	if err != nil {
		return err
	}
	if input.Action == work.ActionRunBuild && receipt.ReceiptPhase == agentwire.Completed && receipt.Code == "" {
		build, err := matchVerifiedBuild(input, receipt, intent.Issued, a.now)
		if err != nil {
			return err
		}
		if err := a.tx.SaveVerifiedBuild(ctx, row, build); err != nil {
			return err
		}
	} else if receipt.GetVerifiedGitBuild() != nil {
		return cpipc.ErrDenied
	}
	return a.tx.SaveBuildTerminal(ctx, row)
}

func (a agentAuthorityTx) verifySignedBuilderEnvelope(row postgres.CommittedNodeReceipt,
	intent postgres.SignedBuildIntent) (agentwire.SignerEnvelope, agentwire.SignerInput, error) {
	input, err := agentwire.DecodeSignerInput(intent.Input)
	if err != nil || intent.Policy == 0 || intent.KeyID != a.key.ID ||
		intent.Issued.Before(a.key.NotBefore) || intent.Expires.After(a.key.Expires) {
		return agentwire.SignerEnvelope{}, agentwire.SignerInput{}, cpipc.ErrDenied
	}
	envelope, err := a.buildReceiptEnvelope(row, intent, input)
	if err != nil || envelope.WorkDigest != row.WorkDigest {
		return agentwire.SignerEnvelope{}, agentwire.SignerInput{}, cpipc.ErrDenied
	}
	raw, err := envelope.SigningInput(intent.Nonce)
	if err != nil || !ed25519.Verify(a.key.Public[:], raw, intent.Signature) {
		return agentwire.SignerEnvelope{}, agentwire.SignerInput{}, cpipc.ErrDenied
	}
	return envelope, input, nil
}

func (a agentAuthorityTx) buildReceiptEnvelope(row postgres.CommittedNodeReceipt, intent postgres.SignedBuildIntent,
	input agentwire.SignerInput) (agentwire.SignerEnvelope, error) {
	return agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		InstallationID: a.scope.Installation, OrganizationID: a.scope.Org, ProjectID: intent.Project, EnvironmentID: intent.Environment,
		ResourceID: row.Resource, Role: work.RoleBuilder, Scope: work.ScopeEnvironment, Input: input, IssuedAt: intent.Issued,
		WorkAuthorization: agentwire.WorkAuthorization{
			WorkAttempt: agentwire.WorkAttempt{OperationID: row.Operation, AgentID: a.scope.Agent, TargetID: a.row.Target,
				Step: work.StepNumber(row.Step), Sequence: row.Sequence, Attempt: row.Attempt, LeaseFence: work.ResourceFence(row.LeaseFence),
				TrustGeneration: work.Generation(a.row.Trust), EnrollmentGeneration: work.Generation(a.row.Enrollment),
				ResourceGeneration: work.Generation(row.Generation), ResourceFence: work.ResourceFence(row.ResourceFence)},
			InputDigest: input.Digest, KeyID: intent.KeyID, PolicyGeneration: intent.Policy, ExpiresAt: intent.Expires,
		},
	})
}

func matchVerifiedBuild(input agentwire.SignerInput, receipt *agentwire.Receipt, issued, now time.Time) (work.VerifiedBuild, error) {
	report := receipt.GetVerifiedGitBuild()
	approved, ok := input.BuildSource()
	if !ok || !approved.VerifyMembership || report == nil || report.GetSourceId() != approved.ConnectionID ||
		report.GetRepositoryId() != approved.RepositoryID || report.GetApprovedRef() != approved.Ref ||
		report.GetVerifiedCommit() != approved.Commit || len(report.GetImageDigest()) != 32 || report.GetVerifiedAt().CheckValid() != nil {
		return work.VerifiedBuild{}, cpipc.ErrDenied
	}
	source, err := work.ParseID(approved.ConnectionID)
	image, at := work.Digest(report.GetImageDigest()), report.GetVerifiedAt().AsTime()
	if err != nil || source == (work.ID{}) || image == (work.Digest{}) || at.Before(issued) || at.After(now.Add(5*time.Second)) {
		return work.VerifiedBuild{}, cpipc.ErrDenied
	}
	return work.VerifiedBuild{Source: source, Repository: approved.RepositoryID, Ref: approved.Ref, Commit: approved.Commit, Image: image, VerifiedAt: at}, nil
}

func (a agentAuthorityTx) leaseExpiry(ctx context.Context, counter uint64) (time.Time, error) {
	expiry := a.expiry(25 * time.Second)
	if counter == 0 || !slices.Equal(a.row.RoleNames, []string{"builder"}) {
		return expiry, nil
	}
	row, err := a.tx.CommittedReceipt(ctx, a.row, counter)
	if err != nil {
		return time.Time{}, err
	}
	receipt, err := a.verifyCommittedReceipt(row, counter)
	if err != nil {
		return time.Time{}, err
	}
	if receipt.ReceiptPhase != agentwire.Accepted {
		return expiry, nil
	}
	intent, err := a.tx.SignedBuildIntent(ctx, row)
	if err != nil {
		return time.Time{}, err
	}
	if _, _, err := a.verifySignedBuilderEnvelope(row, intent); err != nil {
		return time.Time{}, err
	}
	bound, err := a.tx.BuilderExecutionExpiry(ctx, row)
	if err != nil {
		return time.Time{}, err
	}
	if bound.Before(expiry) {
		expiry = bound
	}
	return expiry, nil
}
