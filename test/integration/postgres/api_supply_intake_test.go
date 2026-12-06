//go:build integration

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type deploymentSupplyFixture struct {
	ctx       context.Context
	admin     *pgx.Conn
	scope     ports.TenantScope
	actor     ports.Principal
	app       work.ID
	registry  work.ID
	source    work.ID
	intake    postgres.SupplyIntake
	service   *plans.Service
	signature ed25519.PrivateKey
}

func (f *apiFixture) checkSupplyIntake(t *testing.T, ctx context.Context, admin *pgx.Conn, store *postgres.Store,
	backend *postgres.IdentityStore, auth *identity.Service, human ports.TenantScope, key secretvalue.Value) {
	t.Helper()
	ref := human.Ref()
	fixture := deploymentSupplyFixture{ctx: ctx, admin: admin}
	require(t, admin.QueryRow(ctx, `SELECT project_id::text, environment_id::text, id::text, registry_id::text, source_id::text
FROM codename.applications WHERE org_id=$1 AND name='scoped-ci'`, ref.OrganizationID.String()).Scan(
		(*stringID)(&ref.ProjectID), (*stringID)(&ref.EnvironmentID), (*stringID)(&fixture.app),
		(*stringID)(&fixture.registry), (*stringID)(&fixture.source)))
	var err error
	fixture.scope, err = model.NewTenantScope(human.Subject(), work.ScopeEnvironment, ref)
	require(t, err)
	fixture.actor, err = model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	pub, priv, err := ed25519.GenerateKey(nil)
	require(t, err)
	fixture.signature = priv
	fixture.exec(t, "UPDATE codename.installations SET issuance_locked=false WHERE id=$1", ref.InstallationID.String())
	defer clear(priv)
	keys := attestation.OCIKeys(func(org, registry work.ID, generation work.Generation) (ed25519.PublicKey, bool) {
		return pub, org == ref.OrganizationID && registry == fixture.registry && generation == 1
	})
	fixture.intake, err = store.NewSupplyIntake(ref.InstallationID, fixture.actor, id.Random{}, keys)
	require(t, err)
	deployments := postgres.DeploymentStore{SourceIntake: true}
	planRows := postgres.NewPlanStore(backend, deployments.Evaluate)
	planStore := deploy.Store{Plans: planRows, Deployments: deployments}
	auditor := audit.New(backend, func(action model.Action) bool { _, found := policy.Lookup(action); return found })
	fixture.service, err = plans.New(planRows, planStore, planStore.Registry(nil), auditor, clock.Real{}, id.Random{},
		auth, auth.ConsumeConfirmationInTx, key)
	require(t, err)
	t.Run("SignedOCI", fixture.checkOCI)
	t.Run("GitPoolAndReceipt", func(t *testing.T) { fixture.checkGit(t, store, f.workerDSN) })
	t.Run("DefersBusyGitHubAppAndRetriesLatestHead", func(t *testing.T) { fixture.checkDeferredGitHubHead(t, store) })
	t.Run("DeploymentConflictDuringSourceIntake", fixture.checkDeploymentConflictDuringSourceIntake)
	t.Run("OnlyOneConcurrentSourceApproval", fixture.checkConcurrentSourceApprovals)
	t.Run("ConflictingSupplyFinalizationFinishesOnlyItsOwnOperation", func(t *testing.T) {
		fixture.checkConflictingSupplyFinalization(t, f.workerDSN)
	})
	t.Run("CollectedImageIsRefusedAtApproval", fixture.checkCollectedImageRefused)
	t.Run("RuntimeSecretVersionPins", fixture.checkRuntimeSecretVersionPins)
}

// An OCI release of a digest the registry collector still holds is refused
// when it is approved, before source intake could attach the image.
func (f deploymentSupplyFixture) checkCollectedImageRefused(t *testing.T) {
	image := work.Digest{97}
	org := f.scope.Ref().OrganizationID
	f.exec(t, "INSERT INTO codename.registry_collection_claims(org_id, registry_id, digest) VALUES ($1,$2,$3)",
		org.String(), f.registry.String(), image[:])
	defer f.exec(t, "DELETE FROM codename.registry_collection_claims WHERE org_id=$1 AND registry_id=$2 AND digest=$3",
		org.String(), f.registry.String(), image[:])
	input := deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + image.String(), RegistryRef: &f.registry}, BaseGeneration: f.generation(t)}
	request := model.RequestID(newFixtureID(t))
	plan, err := f.service.Create(f.ctx, plans.CreateRequest{Scope: f.scope, RequestID: request, Action: deploy.Action, Target: f.app,
		IdempotencyKey: rand.Text(), Input: input})
	require(t, err)
	_, err = f.service.Apply(f.ctx, plans.ApplyRequest{Scope: f.scope, RequestID: request,
		PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
	expectCode(t, err, errcode.RES002)
	var accepted int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.operations WHERE org_id=$1 AND plan_id=$2",
		org, plan.ID).Scan(&accepted))
	if accepted != 0 {
		t.Fatalf("a collected image was approved as %d operations", accepted)
	}
}

func (f deploymentSupplyFixture) checkDeploymentConflictDuringSourceIntake(t *testing.T) {
	first := f.apply(t, deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{91}).String(), RegistryRef: &f.registry}})
	f.requireDeploymentConflict(t, first, deploy.Request{
		OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{92}).String(), RegistryRef: &f.registry},
	})
	job, err := f.intake.Load(f.ctx, first)
	require(t, err)
	if job == nil {
		t.Fatal("the accepted deployment no longer has a supply job")
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	message, err := attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	_, err = f.intake.Finalize(f.ctx, ports.SupplyResult{Ref: first, OCI: &proof})
	require(t, err)
	var hasRelease bool
	require(t, f.admin.QueryRow(f.ctx, "SELECT release_id IS NOT NULL FROM codename.operations WHERE org_id=$1 AND id=$2",
		first.Organization, first.Operation).Scan(&hasRelease))
	if !hasRelease {
		t.Fatal("the first deployment did not create its release")
	}
	finishFixtureRelease(t, f.ctx, f.admin, first.Organization, work.ID(first.Operation), model.OperationSucceeded)
}

func (f deploymentSupplyFixture) checkConcurrentSourceApprovals(t *testing.T) {
	type outcome struct {
		result plans.ApplyResult
		err    error
	}
	started := make(chan struct{})
	results := make(chan outcome, 2)
	generation := f.generation(t)
	for _, image := range []work.Digest{{93}, {94}} {
		request := model.RequestID(newFixtureID(t))
		plan, err := f.service.Create(f.ctx, plans.CreateRequest{Scope: f.scope, RequestID: request, Action: deploy.Action,
			Target: f.app, IdempotencyKey: rand.Text(), Input: deploy.Request{BaseGeneration: generation,
				OCI: &deploy.OCIInput{Digest: "sha256:" + image.String(), RegistryRef: &f.registry}}})
		require(t, err)
		apply := plans.ApplyRequest{Scope: f.scope, RequestID: request, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()}
		go func() {
			<-started
			result, err := f.service.Apply(f.ctx, apply)
			results <- outcome{result, err}
		}()
	}
	close(started)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	require(t, first.err)
	expectCode(t, second.err, errcode.RES002)
	winner := work.ID(first.result.Operation.ID)
	if got := errcode.BlockingOperation(second.err); got != winner {
		t.Fatalf("conflict named %s, want accepted operation %s", got, winner)
	}
	finishFixtureRelease(t, f.ctx, f.admin, f.scope.Ref().OrganizationID, winner, model.OperationCancelled)
}

func (f deploymentSupplyFixture) checkConflictingSupplyFinalization(t *testing.T, workerDSN string) {
	first := f.apply(t, deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{95}).String(), RegistryRef: &f.registry}})
	finishFixtureRelease(t, f.ctx, f.admin, first.Organization, work.ID(first.Operation), model.OperationSucceeded)
	second := f.apply(t, deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{96}).String(), RegistryRef: &f.registry}})
	// Model operations already present when the application-wide guard was installed.
	f.exec(t, "UPDATE codename.operations SET phase='Queued',finished_at=NULL WHERE (org_id,id)=($1,$2)", first.Organization, first.Operation)
	job, err := f.intake.Load(f.ctx, second)
	require(t, err)
	if job == nil {
		t.Fatal("could not load the second supply job")
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	message, err := attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	_, err = f.intake.Finalize(f.ctx, ports.SupplyResult{Ref: second, OCI: &proof})
	expectCode(t, err, errcode.RES002)
	if errcode.BlockingOperation(err) != work.ID(first.Operation) {
		t.Fatalf("finalization did not identify the first operation: %v", err)
	}
	worker, err := postgres.OpenWorker(f.ctx, workerDSN, f.scope.Ref().InstallationID, 1, time.Second)
	require(t, err)
	defer worker.Close()
	require(t, worker.RejectConflictingSupply(f.ctx, second))
	var firstPhase, secondPhase, code string
	var hasRelease bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT first.phase::text, second.phase::text, second.release_id IS NOT NULL,
    (SELECT e.payload#>>'{data,reason}' FROM codename.domain_events e
     WHERE e.org_id=second.org_id AND e.source='/api/v1/operations/' || second.id::text
       AND e.event_type='example.codename.operation.failed')
FROM codename.operations first JOIN codename.operations second ON first.org_id=second.org_id
WHERE (first.org_id,first.id,second.id)=($1,$2,$3)`, first.Organization, first.Operation, second.Operation).
		Scan(&firstPhase, &secondPhase, &hasRelease, &code))
	if firstPhase != "Queued" || secondPhase != "Failed" || hasRelease || code != "E-RES-002" {
		t.Fatalf("first=%s, second=%s, release=%t, code=%s", firstPhase, secondPhase, hasRelease, code)
	}
	finishFixtureRelease(t, f.ctx, f.admin, first.Organization, work.ID(first.Operation), model.OperationCancelled)
}

func (f deploymentSupplyFixture) requireDeploymentConflict(t *testing.T, first ports.SupplyWorkRef, input deploy.Request) {
	t.Helper()
	var phase string
	var hasRelease bool
	require(t, f.admin.QueryRow(f.ctx, "SELECT phase::text, release_id IS NOT NULL FROM codename.operations WHERE org_id=$1 AND id=$2",
		first.Organization, first.Operation).Scan(&phase, &hasRelease))
	if phase != "Queued" || hasRelease {
		t.Fatalf("first source deployment = %s, has release=%t", phase, hasRelease)
	}

	input.BaseGeneration = f.generation(t)
	request := model.RequestID(newFixtureID(t))
	plan, err := f.service.Create(f.ctx, plans.CreateRequest{Scope: f.scope, RequestID: request, Action: deploy.Action, Target: f.app,
		IdempotencyKey: rand.Text(), Input: input})
	require(t, err)
	_, err = f.service.Apply(f.ctx, plans.ApplyRequest{Scope: f.scope, RequestID: request,
		PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
	expectCode(t, err, errcode.RES002)
	var accepted int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.operations WHERE org_id=$1 AND plan_id=$2",
		first.Organization, plan.ID).Scan(&accepted))
	if accepted != 0 {
		t.Fatalf("overlapping approval left %d operations", accepted)
	}
}

func (f deploymentSupplyFixture) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	_, err := f.admin.Exec(f.ctx, statement, args...)
	require(t, err)
}

func (f deploymentSupplyFixture) generation(t *testing.T) work.Generation {
	t.Helper()
	var generation int64
	require(t, f.admin.QueryRow(f.ctx, "SELECT generation FROM codename.applications WHERE org_id=$1 AND id=$2",
		f.scope.Ref().OrganizationID.String(), f.app.String()).Scan(&generation))
	return work.Generation(uint64(generation))
}

func (f deploymentSupplyFixture) apply(t *testing.T, input deploy.Request) ports.SupplyWorkRef {
	t.Helper()
	request := model.RequestID(newFixtureID(t))
	input.BaseGeneration = f.generation(t)
	plan, err := f.service.Create(f.ctx, plans.CreateRequest{
		Scope: f.scope, RequestID: request, Action: deploy.Action, Target: f.app,
		IdempotencyKey: rand.Text(), Input: input,
	})
	require(t, err)
	applied, err := f.service.Apply(f.ctx, plans.ApplyRequest{Scope: f.scope, RequestID: request,
		PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
	require(t, err)
	return ports.SupplyWorkRef{Organization: f.scope.Ref().OrganizationID, Operation: applied.Operation.ID, TrustGeneration: 1}
}

func (f deploymentSupplyFixture) checkOCI(t *testing.T) {
	image := work.Digest{77}
	input := deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + image.String(), RegistryRef: &f.registry}}
	ref := f.apply(t, input)
	job, err := f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil || job.Ready || job.Source.Image != image || job.Source.Registry != f.registry || job.Source.Git != nil {
		t.Fatalf("unexpected approved OCI job: %v", job)
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64", "linux/arm64"}}
	other := *job
	other.Source.Image[0]++
	message, err := attestation.OCIApprovalMessage(other, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	_, err = f.intake.Finalize(f.ctx, ports.SupplyResult{Ref: ref, OCI: &proof})
	expectCode(t, err, errcode.WORK001)
	message, err = attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	result := ports.SupplyResult{Ref: ref, OCI: &proof}

	registryBump := "UPDATE codename.registry_accounts SET generation=$1 WHERE org_id=$2 AND id=$3"
	f.exec(t, registryBump, 2, ref.Organization.String(), f.registry.String())
	_, err = f.intake.Finalize(f.ctx, result)
	expectCode(t, err, errcode.PLAN003)
	f.exec(t, registryBump, 1, ref.Organization.String(), f.registry.String())
	first, err := f.intake.Finalize(f.ctx, result)
	require(t, err)
	replay, err := f.intake.Finalize(f.ctx, result)
	require(t, err)
	if first == (work.ID{}) || first != replay {
		t.Fatalf("revision replay = %s / %s", first, replay)
	}
	var notices, stored int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.outbox WHERE org_id=$1 AND operation_id=$2 AND payload->>'step_no'='2'",
		ref.Organization.String(), work.ID(ref.Operation).String()).Scan(&notices))
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.artifact_submissions WHERE org_id=$1 AND application_id=$2 AND digest=$3",
		ref.Organization.String(), f.app.String(), image[:]).Scan(&stored))
	if notices != 1 || stored != 1 {
		t.Fatalf("release dispatches=%d and artifacts=%d after replay", notices, stored)
	}
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationSucceeded)
	reused := f.apply(t, input)
	finishFixtureRelease(t, f.ctx, f.admin, reused.Organization, work.ID(reused.Operation), model.OperationSucceeded)
}

func (f deploymentSupplyFixture) checkGit(t *testing.T, store *postgres.Store, workerDSN string) {
	org := f.scope.Ref().OrganizationID.String()
	host, pool, other := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	f.exec(t, "INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES ($1,$2,'supply-builder','{builder}','byo')", org, host.String())
	for index, poolID := range []work.ID{pool, other} {
		f.exec(t, "INSERT INTO codename.build_pools(org_id,id,name,architecture,max_concurrent) VALUES ($1,$2,$3,'amd64',1)", org, poolID.String(), []string{"supply-first", "supply-second"}[index])
		f.exec(t, "INSERT INTO codename.build_pool_members(org_id,pool_id,server_id) VALUES ($1,$2,$3)", org, poolID.String(), host.String())
	}
	input := deploy.Request{BaseGeneration: f.generation(t), Git: &deploy.GitInput{BuildPoolRef: &pool, SourceSHA: strings.Repeat("4", 40)}}
	_, err := f.service.Create(f.ctx, plans.CreateRequest{
		Scope: f.scope, RequestID: model.RequestID(newFixtureID(t)), Action: deploy.Action, Target: f.app,
		IdempotencyKey: rand.Text(), Input: input,
	})
	expectCode(t, err, errcode.RUN002)
	secret, push := newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'SUPPLY_REGISTRY_PUSH','file')`,
		org, secret.String())
	f.exec(t, `INSERT INTO codename.secret_versions(org_id,id,secret_id,version_no,purpose) VALUES ($1,$2,$3,1,'registry-push')`,
		org, push.String(), secret.String())
	f.exec(t, "UPDATE codename.registry_accounts SET push_version_id=$1 WHERE org_id=$2 AND id=$3", push.String(), org, f.registry.String())
	ref := f.apply(t, input)
	f.requireDeploymentConflict(t, ref, deploy.Request{
		OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{90}).String(), RegistryRef: &f.registry},
	})
	job, err := f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil || job.Source.Git == nil || job.Source.Git.Pool != pool || job.Source.Git.Builders[0].Server != host ||
		job.Source.PushCredential != push {
		t.Fatal("the approved Git job did not bind the selected build pool and registry push credential")
	}
	f.checkPoolLock(t, workerDSN, *job)
	_, err = f.intake.Finalize(f.ctx, ports.SupplyResult{Ref: ref, VerifiedBuild: newFixtureID(t)})
	expectCode(t, err, errcode.WORK001)
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationFailed)

	// Remove the second eligible pool before using the automatic pool selection.
	f.exec(t, "DELETE FROM codename.build_pool_members WHERE org_id=$1 AND pool_id=$2", org, other.String())
	head := ports.GitHubHeadObservation{Organization: f.scope.Ref().OrganizationID,
		Revision: ports.SourceRevision{Source: ports.SourceConnectionRef(f.source), Ref: "refs/heads/main", Commit: strings.Repeat("6", 40)}}
	ids := id.Random{}
	fence, err := store.BeginGitHubLookup(f.ctx, f.scope.Ref().InstallationID, f.actor, ports.GitHubLookupKey{
		Organization: head.Organization, Source: head.Revision.Source, Ref: head.Revision.Ref,
	})
	require(t, err)
	head.Fence = fence.Number
	admitted, err := store.AdmitGitHubHead(f.ctx, f.scope.Ref().InstallationID, f.actor, head, ids, store.GitHubSourceIntake(ids))
	require(t, err)
	if !admitted.Admitted {
		t.Fatal("new trusted head did not enqueue a Git build")
	}
	var operation work.ID
	require(t, f.admin.QueryRow(f.ctx, "SELECT id::text FROM codename.operations WHERE org_id=$1 AND subject_id=$2 AND authority='github-trigger'",
		org, f.app.String()).Scan((*stringID)(&operation)))
	ref.Operation = ports.OperationID(operation)
	job, err = f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil || job.Source.Git == nil || job.Source.Git.Revision != head.Revision || job.Source.Git.Pool != pool {
		t.Fatalf("wrong draft for a triggered Git build: %v", job)
	}
	evidence := f.seedSupplyReceipt(t, *job, host)
	result := ports.SupplyResult{Ref: ref, VerifiedBuild: evidence}
	update := "UPDATE codename.verified_builder_evidence SET verified_commit=$1 WHERE org_id=$2 AND id=$3"
	f.exec(t, update, strings.Repeat("7", 40), org, evidence.String())
	_, err = f.intake.Finalize(f.ctx, result)
	expectCode(t, err, errcode.WORK001)
	f.exec(t, update, head.Revision.Commit, org, evidence.String())
	rev, err := f.intake.Finalize(f.ctx, result)
	require(t, err)
	var sha, proof string
	require(t, f.admin.QueryRow(f.ctx, "SELECT source_sha, verified_build_ref::text FROM codename.revisions WHERE org_id=$1 AND id=$2",
		org, rev.String()).Scan(&sha, &proof))
	if sha != head.Revision.Commit || proof != evidence.String() {
		t.Fatalf("revision recorded commit and proof %q, %q", sha, proof)
	}
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationSucceeded)
	t.Run("HoldOnPolicyChange", func(t *testing.T) {
		f.checkSupplyWorkerPolicyChange(t, workerDSN, deploy.Request{
			Git: &deploy.GitInput{BuildPoolRef: &pool, SourceSHA: head.Revision.Commit},
		})
	})
}

func (f deploymentSupplyFixture) checkSupplyWorkerPolicyChange(t *testing.T, workerDSN string, input deploy.Request) {
	t.Helper()
	ref := f.apply(t, input)
	t.Cleanup(func() {
		f.exec(t, `UPDATE codename.operations SET phase='Cancelled', reason=NULL, finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2)`, ref.Organization, ref.Operation)
	})
	worker, err := postgres.OpenWorker(f.ctx, workerDSN, f.scope.Ref().InstallationID, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	notice := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ref.Organization},
		OperationID: ref.Operation, Step: 1, TrustGeneration: ref.TrustGeneration}
	has, err := worker.HasSupplyApproval(f.ctx, notice, f.actor)
	require(t, err)
	if !has {
		t.Fatal("the worker did not recognize the approved source deployment")
	}
	org := ref.Organization.String()
	f.exec(t, "UPDATE codename.organizations SET policy_generation=policy_generation+1 WHERE id=$1", org)
	t.Cleanup(func() {
		f.exec(t, "UPDATE codename.organizations SET policy_generation=policy_generation-1 WHERE id=$1", org)
	})
	_, err = worker.HasSupplyApproval(f.ctx, notice, f.actor)
	expectCode(t, err, errcode.WORK002)
	var phase, reason string
	require(t, f.admin.QueryRow(f.ctx, "SELECT phase::text,coalesce(reason,'') FROM codename.operations WHERE org_id=$1 AND id=$2",
		org, work.ID(ref.Operation)).Scan(&phase, &reason))
	if phase != "Held" || reason != "policy-changed" {
		t.Fatalf("the source deployment settled as %s (%s)", phase, reason)
	}
}

func (f deploymentSupplyFixture) checkPoolLock(t *testing.T, workerDSN string, job ports.SupplyJob) {
	t.Helper()
	store, err := postgres.OpenWorker(f.ctx, workerDSN, job.Scope.InstallationID, 3, time.Minute)
	require(t, err)
	defer store.Close()
	require(t, store.WithBuildPoolSlot(f.ctx, job, func() error {
		err := store.WithBuildPoolSlot(f.ctx, job, func() error {
			t.Error("second worker entered a one-slot pool")
			return nil
		})
		if err != postgres.ErrBuildPoolBusy {
			t.Errorf("busy build pool = %v", err)
		}
		return nil
	}))
	require(t, store.WithBuildPoolSlot(f.ctx, job, func() error { return nil }))
}

func (f deploymentSupplyFixture) seedSupplyReceipt(t *testing.T, job ports.SupplyJob, host work.ID) work.ID {
	t.Helper()
	org, op := job.Ref.Organization.String(), work.ID(job.Ref.Operation).String()
	target, agent, evidence := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t)
	// The signer/agent wire round is covered separately. This fixture inserts its
	// verified receipt projection under the live PostgreSQL foreign keys.
	f.exec(t, "INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES ($1,$2,'docker',$3)", org, target, host.String())
	f.exec(t, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES ($1,$2,$3,'{builder}',sha256('supply-agent'),sha256('supply-key'),1,1,now())`, org, agent, target)
	f.exec(t, `INSERT INTO codename.operation_steps(org_id,operation_id,step_no,target_id,agent_id,work_digest)
VALUES ($1,$2,1,$3,$4,sha256('build'))`, org, op, target, agent)
	f.exec(t, `INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES ($1,$2,1,1,1,$3,$4,'builder',$2,1,1,sha256('build'),sha256($2::uuid::text::bytea),
'RunBuild','build',now(),now()+interval '10 seconds',1,1,1,1)`, org, op, target, agent)
	f.exec(t, `INSERT INTO codename.signed_envelopes(org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES ($1,$2,1,1,'fixture',decode(repeat('00',64),'hex'))`, org, op)
	f.exec(t, `INSERT INTO codename.work_receipts(org_id,operation_id,step_no,work_digest,sequence_no,attempt,
agent_id,target_id,phase,observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
VALUES ($1,$2,1,sha256('build'),1,1,$3,$4,'Accepted',1,1,sha256('accepted'),sha256('accepted'),'accepted','fixture',decode(repeat('00',64),'hex')),
       ($1,$2,1,sha256('build'),1,1,$3,$4,'Completed',1,2,sha256('completed'),sha256('completed'),'completed','fixture',decode(repeat('00',64),'hex'))`, org, op, agent, target)
	f.exec(t, `INSERT INTO codename.verified_builder_evidence(org_id,id,source_id,operation_id,step_no,sequence_no,approved_ref,verified_commit,image_digest)
VALUES ($1,$2,$3,$4,1,1,$5,$6,sha256('fresh build'))`, org, evidence.String(), f.source.String(), op,
		string(job.Source.Git.Revision.Ref), job.Source.Git.Revision.Commit)
	return evidence
}
