package postgres

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

type SigningBuildApproval struct {
	Job                                ports.SupplyJob
	Principal, Credential, Observation work.ID
	CredentialExpires                  time.Time
	Plan                               work.ID
	PlanDigest                         work.Digest
	Phase                              model.OperationPhase
}

type BuildProposal struct {
	Lease                   ports.LeaseFence
	Agent, Target, Artifact work.ID
	Policy, Enrollment      work.Generation
	ResourceFence           work.ResourceFence
	Issued, Expires         time.Time
	Nonce                   [32]byte
	Input, Signature        []byte
	SigningKeyID            string
	UnsignedPredecessors    bool
}

const signingRunBuildApproval = `
SELECT op.project_id, op.environment_id, app.id, p.id, p.plan_digest::bytea, p.sanitized_diff, op.phase::text,
       op.actor_id, h.id, h.expires_at, observed.id, observed.source_id, observed.source_ref, observed.observed_sha,
       p.typed_input->'git'->>'sourceSha'
FROM operations op
JOIN operation_authorizations a ON (a.org_id,a.operation_id)=(op.org_id,op.id)
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(op.org_id,op.plan_id,op.plan_digest)
JOIN organizations org ON org.id=op.org_id AND org.installation_id=$4
JOIN installations i ON i.id=org.installation_id
JOIN environments env ON (env.org_id,env.project_id,env.id)=(op.org_id,op.project_id,op.environment_id)
JOIN applications app ON (app.org_id,app.project_id,app.environment_id,app.id)
                         =(op.org_id,op.project_id,op.environment_id,op.subject_id)
LEFT JOIN trigger_observations observed ON (observed.org_id,observed.id)=(op.org_id,op.trigger_ref)
     AND (observed.source_id,observed.id)=(app.source_id,op.authority_ref)
LEFT JOIN memberships m ON (m.org_id,m.user_id)=(op.org_id,a.principal_user_id)
LEFT JOIN human_sessions h ON (h.id,h.user_id)=(a.principal_session_id,a.principal_user_id)
LEFT JOIN users u ON u.id=h.user_id
WHERE op.org_id=$1 AND op.id=$2
  AND op.trust_generation=$3 AND i.trust_generation=$3
  AND NOT (i.issuance_locked OR i.restore_locked OR i.upgrade_failed_locked)
  AND op.policy_generation=greatest(org.policy_generation,env.policy_generation)
  AND op.phase IN ('Queued','Resolve','Build','Publish') AND op.cancel_requested_at IS NULL AND op.release_id IS NULL
  AND op.action='planAppDeploy' AND op.scope_kind='environment'
  AND (p.project_id,p.environment_id,p.subject_id,p.action,p.actor_id,p.trust_generation,p.base_policy_generation)
      =(op.project_id,op.environment_id,op.subject_id,op.action,op.actor_id,op.trust_generation,op.policy_generation)
  AND p.phase='Applied' AND a.authorized_by=op.actor_id AND app.archived_at IS NULL AND app.generation=p.base_generation
  AND ( (op.authority='github-trigger' AND p.actor_kind='trigger' AND observed.id IS NOT NULL)
     OR (op.authority='managed' AND p.actor_kind='human' AND op.actor_id=u.id
          AND m.role='admin' AND m.revoked_at IS NULL AND u.disabled_at IS NULL
          AND h.revoked_at IS NULL AND h.trust_generation=i.trust_generation
          AND h.credential_generation=u.credential_generation AND h.expires_at>statement_timestamp()) )`

func (tx *SigningStepTx) BuildApproval(ctx context.Context) (SigningBuildApproval, error) {
	var approved SigningBuildApproval
	org, operation := postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID))
	_, err := tx.tx.Exec(ctx, `SELECT set_config('app.subject_id',principal_user_id::text,true)
FROM operation_authorizations WHERE org_id=$1 AND operation_id=$2 AND authority='managed'`, org, operation)
	if err != nil {
		return approved, databaseError("could not bind build approval subject", err)
	}
	var project, environment, app, plan, actor, session, observation, source pgtype.UUID
	var digest, snapshot []byte
	var expires pgtype.Timestamptz
	var ref, commit, typedCommit pgtype.Text
	err = tx.tx.QueryRow(ctx, signingRunBuildApproval, org, operation, signedStepGeneration(uint64(tx.key.TrustGeneration)), postgresID(tx.installation)).
		Scan(&project, &environment, &app, &plan, &digest, &snapshot, &approved.Phase, &actor, &session, &expires, &observation, &source, &ref, &commit, &typedCommit)
	if err != nil {
		return approved, rowError("could not read API build approval", err)
	}
	var reviews []storedDeployment
	if json.Unmarshal(snapshot, &reviews) != nil || len(reviews) != 1 || reviews[0].Intent.Source == nil ||
		reviews[0].Intent.Source.Git == nil || len(digest) != 32 {
		return approved, ErrTenantScope
	}
	approved.Principal, approved.Credential, approved.Observation = actor.Bytes, session.Bytes, observation.Bytes
	approved.CredentialExpires, approved.Plan, approved.PlanDigest = expires.Time, plan.Bytes, work.Digest(digest)
	git := reviews[0].Intent.Source.Git
	if observation.Valid {
		if git.Revision != (ports.SourceRevision{Source: ports.SourceConnectionRef(source.Bytes), Ref: ports.ApprovedGitRef(ref.String), Commit: commit.String}) {
			return approved, ErrTenantScope
		}
	} else if git.Revision.Commit != typedCommit.String || !typedCommit.Valid {
		return approved, ErrTenantScope
	}
	approved.Job = ports.SupplyJob{
		Ref:         ports.SupplyWorkRef{Organization: tx.key.OrganizationID, Operation: tx.key.OperationID, TrustGeneration: tx.key.TrustGeneration},
		Scope:       model.ScopeRef{InstallationID: tx.installation, OrganizationID: tx.key.OrganizationID, ProjectID: project.Bytes, EnvironmentID: environment.Bytes},
		Application: app.Bytes, Source: *reviews[0].Intent.Source,
		Artifact: work.BuildArtifactID(tx.key.OrganizationID, work.ID(tx.key.OperationID), plan.Bytes),
	}
	return approved, tx.checkBuildBindings(ctx, approved.Job)
}

func (tx *SigningStepTx) checkBuildBindings(ctx context.Context, job ports.SupplyJob) error {
	source, git := job.Source, job.Source.Git
	row, err := sqlgen.New(tx.tx).ReadDeploymentSource(ctx, sqlgen.ReadDeploymentSourceParams{
		OrgID: postgresID(job.Ref.Organization), ProjectID: postgresID(job.Scope.ProjectID), EnvironmentID: postgresID(job.Scope.EnvironmentID),
		ID: postgresID(job.Application), RegistryID: postgresID(source.Registry),
	})
	if err != nil {
		return rowError("could not read current build bindings", err)
	}
	ref := row.ApprovedBranch.String
	if !strings.HasPrefix(ref, "refs/heads/") {
		ref = "refs/heads/" + ref
	}
	if !row.SourceUsable || row.SourceID.Bytes != work.ID(git.Revision.Source) ||
		row.SourceGeneration != signedStepGeneration(uint64(git.Generation)) || row.PrivateKeyVersionID.Bytes != git.AppKey ||
		row.GithubInstallationID.String != strconv.FormatInt(git.Installation, 10) || row.RepositoryID.String != strconv.FormatInt(git.Repository, 10) ||
		ref != string(git.Revision.Ref) || row.RegistryGeneration != signedStepGeneration(uint64(source.RegistryGeneration)) ||
		row.PushVersionID.Bytes != source.PushCredential || row.Origin+"/"+row.Repository != source.Repository {
		return ErrTenantScope
	}
	var current ports.DeploymentGitSource
	if loadDockerfileInput(row.Spec, &current) != nil || current.ClaimedURL != git.ClaimedURL || !reflect.DeepEqual(current.Build, git.Build) {
		return ErrTenantScope
	}
	return nil
}

func (tx *SigningStepTx) ApprovedBuilder(ctx context.Context, job ports.SupplyJob, agent work.ID) (BuildNode, []BuildMaterial, error) {
	node, err := loadBuildNode(ctx, tx.tx, job, agent)
	if err != nil {
		return node, nil, err
	}
	material, err := loadBuildMaterial(ctx, tx.tx, job)
	return node, material, err
}

func (tx *SigningStepTx) BuildProposal(ctx context.Context) (BuildProposal, error) {
	var p BuildProposal
	var target, agent, artifact, holder pgtype.UUID
	var attempt int32
	var lease, resource, policy, enrollment int64
	var leaseExpires time.Time
	var digest, nonce []byte
	var signingKey pgtype.Text
	err := tx.tx.QueryRow(ctx, `
SELECT s.lease_holder,s.attempt,s.lease_fence::bigint,s.lease_expires_at,s.work_digest::bytea,
       i.target_id,i.agent_id,i.resource_id,i.resource_fence::bigint,i.policy_generation::bigint,
       i.enrollment_generation::bigint,i.nonce,i.canonical_input,i.issued_at,i.expires_at,e.key_id,e.signature,
       NOT EXISTS (SELECT FROM signed_envelopes prior WHERE (prior.org_id,prior.operation_id,prior.step_no)
        =(s.org_id,s.operation_id,s.step_no) AND prior.sequence_no<i.sequence_no)
FROM operation_steps s
JOIN step_signing_intents i USING (org_id,operation_id,step_no,attempt)
JOIN resource_fences f ON (f.org_id,f.target_id,f.resource_id,f.resource_generation)=(i.org_id,i.target_id,i.resource_id,i.resource_generation)
LEFT JOIN signed_envelopes e ON (e.org_id,e.operation_id,e.step_no,e.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
WHERE s.org_id=$1 AND s.operation_id=$2 AND s.step_no=$3
  AND s.completed_at IS NULL AND s.lease_expires_at>statement_timestamp()
  AND i.role='builder' AND i.resource_generation=1 AND i.attempt=i.sequence_no AND i.trust_generation=$4
  AND i.target_id=s.target_id AND i.agent_id=s.agent_id
  AND i.work_digest=s.work_digest AND i.lease_fence=s.lease_fence
  AND f.work_digest=i.work_digest AND f.fence_token=i.resource_fence`,
		postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)), signedStepNumber(uint32(tx.key.Step)), signedStepGeneration(uint64(tx.key.TrustGeneration))).
		Scan(&holder, &attempt, &lease, &leaseExpires, &digest, &target, &agent, &artifact, &resource, &policy, &enrollment, &nonce, &p.Input, &p.Issued, &p.Expires, &signingKey, &p.Signature, &p.UnsignedPredecessors)
	if err != nil {
		return p, rowError("could not read proposed build work", err)
	}
	if len(digest) != 32 || len(nonce) != 32 {
		return p, ErrTenantScope
	}
	p.Lease = ports.LeaseFence{Key: tx.key, Attempt: unsignedStepNumber(attempt), Token: work.ResourceFence(unsignedCounter(lease)),
		ExpiresAt: leaseExpires, WorkDigest: work.Digest(digest)}
	p.Lease.Key.HolderID = holder.Bytes
	p.Agent, p.Target, p.Artifact = agent.Bytes, target.Bytes, artifact.Bytes
	p.ResourceFence, p.Policy, p.Enrollment = work.ResourceFence(unsignedCounter(resource)), work.Generation(unsignedCounter(policy)), work.Generation(unsignedCounter(enrollment))
	p.Nonce, p.SigningKeyID = [32]byte(nonce), signingKey.String
	return p, nil
}
