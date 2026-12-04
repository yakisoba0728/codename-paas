package bootstrap

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type buildIssuer struct {
	store  *postgres.Store
	signer cpipc.StepSigner
	holder work.ID
	keys   func() *secrets.StorageKeyring
	github *github.Client
	appJWT func(context.Context, ports.SupplyJob) (secretvalue.Value, error)
}

type buildRound struct {
	step  work.StepNumber
	batch uint32
	agent work.ID
}

func (i buildIssuer) build(ctx context.Context, job ports.SupplyJob) (work.ID, error) {
	if job.Source.Git == nil || job.Artifact == (work.ID{}) || job.Source.Registry == (work.ID{}) ||
		job.Source.Git.Revision.Source == (ports.SourceConnectionRef{}) {
		return work.ID{}, errcode.RUN002
	}
	round, done, err := i.currentRound(ctx, job)
	if err != nil || done != (work.ID{}) {
		return done, err
	}
	existing, err := i.store.BuildDraft(ctx, i.stepKey(job, round.step))
	if err != nil && !errors.Is(err, postgres.ErrNotFound) {
		return work.ID{}, err
	}
	if existing.Attempt == round.batch && existing.Signed {
		return i.waitBuild(ctx, job, existing.Lease)
	}
	if existing.Agent != (work.ID{}) {
		round.agent = existing.Agent
	}
	node, material, err := i.store.Builder(ctx, job, round.agent)
	if errors.Is(err, postgres.ErrNotFound) {
		return work.ID{}, buildDelay{after: work.BuildRetryDelay, cause: errcode.RUN002}
	}
	if err != nil {
		return work.ID{}, err
	}
	var lease ports.LeaseFence
	err = i.withBuildSource(ctx, job, func(ctx context.Context, source github.Source, token secretvalue.Value) error {
		if err := i.deliverBuildMaterial(ctx, job, round, node, material, token); err != nil {
			return err
		}
		git := job.Source.Git
		if err := i.github.CheckBuildReadToken(ctx, source, git.ClaimedURL, git.Revision.Commit, token); err != nil {
			return buildDelay{after: work.BuildRetryDelay, cause: errcode.New(errcode.RUN002, err)}
		}
		input, err := approvedRunBuild(job, material)
		if err != nil {
			return err
		}
		lease, err = i.submitBuildStep(ctx, job, i.stepKey(job, round.step), round.batch, node, input, nil)
		return err
	})
	if err != nil {
		return work.ID{}, err
	}
	return i.waitBuild(ctx, job, lease)
}

func (i buildIssuer) withBuildSource(ctx context.Context, job ports.SupplyJob,
	run func(context.Context, github.Source, secretvalue.Value) error) error {
	git := job.Source.Git
	branch, ok := strings.CutPrefix(string(git.Revision.Ref), "refs/heads/")
	if !ok {
		return errcode.RUN002
	}
	source := github.Source{InstallationID: git.Installation, RepositoryID: git.Repository, Branch: branch}
	jwt, err := i.appJWT(ctx, job)
	if err != nil {
		return err
	}
	defer jwt.Destroy()
	called := false
	err = i.github.WithBuildReadToken(ctx, source, git.ClaimedURL, git.Revision.Commit, jwt, func(token secretvalue.Value) error {
		called = true
		jwt.Destroy()
		return run(ctx, source, token)
	})
	if err != nil && !called {
		return buildDelay{after: work.BuildRetryDelay, cause: errcode.New(errcode.RUN002, err)}
	}
	return err
}

func (i buildIssuer) currentRound(ctx context.Context, job ports.SupplyJob) (buildRound, work.ID, error) {
	current := buildRound{step: work.BuildStepStart, batch: 1}
	terminal, err := i.store.BuildTerminal(ctx, job.Ref, 0)
	if errors.Is(err, postgres.ErrNotFound) {
		return current, work.ID{}, nil
	}
	if err != nil {
		return current, work.ID{}, err
	}
	if terminal.Phase == "Completed" && terminal.Code == "" {
		return current, job.Artifact, nil
	}
	return nextBuildRound(terminal, time.Now())
}

func nextBuildRound(terminal postgres.BuildTerminal, now time.Time) (buildRound, work.ID, error) {
	round := buildRound{step: terminal.Step, batch: terminal.Attempt + 1, agent: terminal.Agent}
	delay, ok := supply.RunBuildRetryDelay(work.ActionRunBuild, terminal.Phase, terminal.Code)
	if !ok {
		return round, work.ID{}, terminalBuildError(terminal)
	}
	if terminal.Phase == "Completed" {
		round.step, round.batch = work.NextBuildStep(terminal.Step), 1
	}
	if round.batch > work.MaxBuildAttempt {
		return round, work.ID{}, errcode.RUN002
	}
	if left := terminal.Verified.Add(delay).Sub(now); left > 0 {
		return round, work.ID{}, buildDelay{after: left, cause: errcode.RUN002}
	}
	return round, work.ID{}, nil
}

type buildDelay struct {
	after time.Duration
	cause error
}

func (d buildDelay) Error() string             { return d.cause.Error() }
func (d buildDelay) Unwrap() error             { return d.cause }
func (d buildDelay) RetryAfter() time.Duration { return d.after }

func (i buildIssuer) stepKey(job ports.SupplyJob, step work.StepNumber) ports.StepKey {
	return ports.StepKey{OrganizationID: job.Ref.Organization, OperationID: job.Ref.Operation, Step: step,
		HolderID: i.holder, TrustGeneration: job.Ref.TrustGeneration}
}

func (i buildIssuer) deliverBuildMaterial(ctx context.Context, job ports.SupplyJob, round buildRound, node postgres.BuildNode,
	material []postgres.BuildMaterial, token secretvalue.Value) error {
	for index, entry := range material {
		step, ok := work.BuildDeliveryStep(round.step, round.batch, index)
		if !ok {
			return errcode.WORK001
		}
		if err := i.deliverOneBuildValue(ctx, job, node, i.stepKey(job, step), entry, token); err != nil {
			return err
		}
	}
	return nil
}

func (i buildIssuer) deliverOneBuildValue(ctx context.Context, job ports.SupplyJob, node postgres.BuildNode, key ports.StepKey,
	material postgres.BuildMaterial, token secretvalue.Value) error {
	terminal, err := i.store.BuildTerminal(ctx, job.Ref, key.Step)
	if err == nil {
		if terminal.Phase == "Completed" && terminal.Code == "" {
			return nil
		}
		return buildDelay{after: work.BuildRetryDelay, cause: errcode.RUN002}
	}
	if !errors.Is(err, postgres.ErrNotFound) {
		return err
	}
	draft, err := i.store.BuildDraft(ctx, key)
	if err != nil && !errors.Is(err, postgres.ErrNotFound) {
		return err
	}
	raw := draft.Input
	if len(raw) == 0 {
		raw, err = i.sealBuildValue(ctx, job, node, key, material, token)
		if err != nil {
			return err
		}
	}
	lease, err := i.submitBuildStep(ctx, job, key, 1, node, raw, &material)
	if err != nil {
		return err
	}
	terminal, err = i.waitBuildStep(ctx, job, lease)
	if err == nil && (terminal.Phase != "Completed" || terminal.Code != "") {
		return buildDelay{after: work.BuildRetryDelay, cause: errcode.RUN002}
	}
	return err
}

func (i buildIssuer) sealBuildValue(ctx context.Context, job ports.SupplyJob, node postgres.BuildNode, key ports.StepKey,
	material postgres.BuildMaterial, token secretvalue.Value) ([]byte, error) {
	ref := material.Ref
	binding, err := agentwire.BuildDeliveryBinding(work.WorkKey{InstallationID: job.Scope.InstallationID, OrganizationID: key.OrganizationID,
		OperationID: work.ID(key.OperationID), Step: key.Step, TargetID: node.Target}, node.Agent, node.Enrollment, node.KeyID, ref.SecretID, ref.VersionID, string(ref.Purpose))
	if err != nil {
		return nil, err
	}
	var sealed []byte
	if ref.Purpose == "source-key" {
		sealed, err = secrets.SealBuildValue(ref, node.PublicKey, node.KeyID, binding, token)
	} else {
		encrypted, scope, readErr := i.store.BuildCiphertext(ctx, job, ref)
		err = readErr
		if err == nil {
			sealed, err = secrets.SealStoredBuildValue(i.keys(), scope, ref, encrypted, node.PublicKey, node.KeyID, binding)
		}
	}
	if err != nil {
		return nil, errcode.New(errcode.RUN002, err)
	}
	return approvedBuildDelivery(job.Artifact, node, material, sealed)
}

func (i buildIssuer) submitBuildStep(ctx context.Context, job ports.SupplyJob, key ports.StepKey,
	attempt uint32, node postgres.BuildNode, raw []byte, material *postgres.BuildMaterial) (ports.LeaseFence, error) {
	digest, err := buildWorkDigest(job, key.Step, node, raw)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	if err := i.store.EnsureStep(ctx, key, digest, node.Target, node.Agent); err != nil {
		return ports.LeaseFence{}, err
	}
	draft, err := i.store.BuildDraft(ctx, key)
	if err != nil {
		return ports.LeaseFence{}, err
	}
	lease := draft.Lease
	if draft.Attempt != attempt {
		lease, err = i.store.AcquireBuildStep(ctx, key, attempt)
		if err != nil {
			return ports.LeaseFence{}, err
		}
	} else if draft.Holder != i.holder || !time.Now().Before(lease.ExpiresAt) {
		return ports.LeaseFence{}, postgres.ErrLeaseBusy
	}
	if draft.Signed && draft.Attempt == attempt {
		return lease, nil
	}
	if err := i.store.ProposeBuildStep(ctx, lease, node, job.Artifact, raw, material); err != nil {
		return ports.LeaseFence{}, err
	}
	_, err = i.signer.SignApprovedStep(ctx, ports.ApprovedStepRef{Key: key, Fence: lease})
	return lease, err
}

func buildWorkDigest(job ports.SupplyJob, step work.StepNumber, node postgres.BuildNode, raw []byte) (work.Digest, error) {
	input, err := agentwire.DecodeSignerInput(raw)
	if err != nil {
		return work.Digest{}, err
	}
	wire, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
		InstallationID: job.Scope.InstallationID, OrganizationID: job.Ref.Organization, ProjectID: job.Scope.ProjectID, EnvironmentID: job.Scope.EnvironmentID,
		ResourceID: job.Artifact, Role: work.RoleBuilder, Scope: work.ScopeEnvironment, Input: input,
		WorkAuthorization: agentwire.WorkAuthorization{InputDigest: input.Digest, WorkAttempt: agentwire.WorkAttempt{
			OperationID: work.ID(job.Ref.Operation), AgentID: node.Agent, TargetID: node.Target, Step: step, ResourceGeneration: 1,
		}},
	})
	return wire.WorkDigest, err
}

func (i buildIssuer) waitBuild(ctx context.Context, job ports.SupplyJob, lease ports.LeaseFence) (work.ID, error) {
	result, err := i.waitBuildStep(ctx, job, lease)
	if err != nil {
		return work.ID{}, err
	}
	if result.Phase == "Completed" && result.Code == "" {
		return job.Artifact, nil
	}
	if delay, ok := supply.RunBuildRetryDelay(work.ActionRunBuild, result.Phase, result.Code); ok {
		return work.ID{}, buildDelay{after: max(time.Second, time.Until(result.Verified.Add(delay))), cause: errcode.RUN002}
	}
	return work.ID{}, terminalBuildError(result)
}

func terminalBuildError(terminal postgres.BuildTerminal) error {
	code := errcode.Code(terminal.Code)
	if terminal.Phase == "Completed" && (code == errcode.BUILD001 || code == errcode.BUILD002) ||
		terminal.Phase == "Rejected" && code == errcode.RUN001 {
		return code
	}
	return errcode.PLATFORM001
}

func (i buildIssuer) waitBuildStep(ctx context.Context, job ports.SupplyJob, lease ports.LeaseFence) (postgres.BuildTerminal, error) {
	receiptPoll := time.NewTicker(200 * time.Millisecond)
	defer receiptPoll.Stop()
	renewal := time.NewTicker(5 * time.Second)
	defer renewal.Stop()
	for {
		result, err := i.store.BuildTerminal(ctx, job.Ref, lease.Key.Step)
		if err == nil && result.Attempt == lease.Attempt {
			return result, nil
		}
		if err != nil && !errors.Is(err, postgres.ErrNotFound) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-receiptPoll.C:
		case <-renewal.C:
			next, renewErr := i.store.Renew(ctx, lease)
			if renewErr == nil {
				lease = next
			} else if !errors.Is(renewErr, postgres.ErrAlreadyDone) && !errors.Is(renewErr, postgres.ErrFenceLost) {
				return result, renewErr
			}
		}
	}
}
