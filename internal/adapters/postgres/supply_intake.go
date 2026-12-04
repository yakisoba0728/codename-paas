package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type SupplyIntake struct {
	store        *Store
	installation work.ID
	principal    ports.Principal
	ids          ports.IDSource
	verifier     ports.OCIProofVerifier
}

func (s *Store) NewSupplyIntake(installation work.ID, principal ports.Principal, ids ports.IDSource, verifier ports.OCIProofVerifier) (SupplyIntake, error) {
	if s.role != API || installation == (work.ID{}) || principal.Kind() != model.SubjectSystem || ids == nil {
		return SupplyIntake{}, ErrTenantScope
	}
	return SupplyIntake{store: s, installation: installation, principal: principal, ids: ids, verifier: verifier}, nil
}

type approvedSupply struct {
	job      ports.SupplyJob
	row      sqlgen.ReadSupplyOperationRow
	review   storedDeployment
	source   sqlgen.ReadDeploymentSourceRow
	evidence *sqlgen.ReadSupplyBuildEvidenceRow
}

func (s SupplyIntake) Load(ctx context.Context, ref ports.SupplyWorkRef) (*ports.SupplyJob, error) {
	var job *ports.SupplyJob
	err := s.withSupply(ctx, ref, func(db *tenantTx, approved *approvedSupply) error {
		if approved != nil {
			if !approved.job.Ready {
				if err := db.verifyApprovedSupply(ctx, approved); err != nil {
					return err
				}
			}
			job = &approved.job
		}
		return nil
	})
	return job, err
}

func (s SupplyIntake) Finalize(ctx context.Context, result ports.SupplyResult) (work.ID, error) {
	var revision work.ID
	err := s.withSupply(ctx, result.Ref, func(db *tenantTx, approved *approvedSupply) error {
		if approved == nil {
			return errcode.PLAN003
		}
		if approved.job.Ready {
			existing, err := db.queries.ReadSupplyReleaseRevision(ctx, sqlgen.ReadSupplyReleaseRevisionParams{
				OrgID: db.org(), ID: approved.row.ReleaseID,
			})
			revision = existing.Bytes
			return lookupError(err)
		}
		if _, err := db.lockApplicationGeneration(ctx, approved.job.Application); err != nil {
			return err
		}
		if err := db.checkApplicationIdle(ctx, approved.job.Application, true, work.ID(approved.job.Ref.Operation)); err != nil {
			return err
		}
		if err := db.verifyApprovedSupply(ctx, approved); err != nil {
			return err
		}
		digest, platforms, err := s.verifySupplyResult(*approved, result)
		if err != nil {
			return err
		}
		revision, err = s.registerSupplyRevision(ctx, db, *approved, digest, platforms)
		if err != nil {
			return err
		}
		return s.activateSupplyRelease(ctx, db, *approved, revision)
	})
	return revision, err
}

func (s *Store) RejectConflictingSupply(ctx context.Context, ref ports.SupplyWorkRef) error {
	return s.inWorkerTx(ctx, ref.Organization, func(tx pgx.Tx, q *sqlgen.Queries) error {
		org, operation := postgresID(ref.Organization), postgresID(work.ID(ref.Operation))
		var locked pgtype.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM operations
WHERE (org_id,id,trust_generation)=($1,$2,$3) AND action='planAppDeploy' AND release_id IS NULL
  AND finished_at IS NULL AND cancel_requested_at IS NULL FOR UPDATE`,
			org, operation, signedStepGeneration(uint64(ref.TrustGeneration))).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not lock conflicting supply operation", err)
		}
		return databaseError("could not settle conflicting supply operation", q.RecordBuildFailure(ctx, sqlgen.RecordBuildFailureParams{
			TargetOrgID: org, OperationID: locked, Code: string(errcode.RES002),
			FailureClass: pgtype.Text{String: model.FailureResourceUnavailable, Valid: true},
		}))
	})
}

func (s SupplyIntake) withSupply(ctx context.Context, ref ports.SupplyWorkRef, run func(*tenantTx, *approvedSupply) error) error {
	if ref.Organization == (work.ID{}) || ref.Operation == (ports.OperationID{}) || ref.TrustGeneration == 0 {
		return errcode.REQ006
	}
	scope, err := model.NewTenantScope(s.principal, work.ScopeOrganization,
		model.ScopeRef{InstallationID: s.installation, OrganizationID: ref.Organization})
	if err != nil {
		return err
	}
	return s.store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		installation := postgresID(s.installation)
		if err := db.queries.BindInstallation(ctx, installation); err != nil {
			return databaseError("could not bind supply installation", err)
		}
		if err := db.queries.ShareTrustLock(ctx, installation); err != nil {
			return databaseError("could not lock supply trust", err)
		}
		approved, err := db.loadApprovedSupply(ctx, ref)
		if err != nil {
			return err
		}
		return run(db, approved)
	})
}

func (db *tenantTx) loadApprovedSupply(ctx context.Context, ref ports.SupplyWorkRef) (*approvedSupply, error) {
	scope := db.session.scope.Ref()
	row, err := db.queries.ReadSupplyOperation(ctx, sqlgen.ReadSupplyOperationParams{
		OrgID: db.org(), ID: postgresID(work.ID(ref.Operation)), InstallationID: postgresID(scope.InstallationID),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, databaseError("could not load approved source operation", err)
	}
	var plans []storedDeployment
	if json.Unmarshal(row.SanitizedDiff, &plans) != nil || len(plans) > 1 {
		return nil, errcode.PLATFORM001
	}
	if len(plans) == 0 || plans[0].Intent.Source == nil {
		return nil, nil
	}
	if !row.AppliedReview || row.OpTrustGeneration <= 0 || row.CurrentTrust != row.OpTrustGeneration ||
		work.Generation(row.OpTrustGeneration) != ref.TrustGeneration {
		return nil, errcode.PLAN003
	}
	scope.ProjectID, scope.EnvironmentID = row.ProjectID.Bytes, row.EnvironmentID.Bytes
	env, err := model.NewTenantScope(db.session.scope.Subject(), work.ScopeEnvironment, scope)
	if err != nil {
		return nil, err
	}
	db.session.scope = env
	approved := approvedSupply{job: ports.SupplyJob{
		Ref: ref, Scope: scope, Application: row.SubjectID.Bytes, ApplicationGeneration: work.Generation(unsignedCounter(row.PlanBaseGeneration)),
		Source: *plans[0].Intent.Source, Ready: row.ReleaseID.Valid,
	}, row: row, review: plans[0]}
	if approved.job.Source.Git != nil {
		approved.job.Artifact = work.BuildArtifactID(ref.Organization, work.ID(ref.Operation), row.PlanID.Bytes)
	}
	return &approved, nil
}

func (db *tenantTx) verifyApprovedSupply(ctx context.Context, approved *approvedSupply) error {
	row, job := approved.row, approved.job
	if row.WritesLocked {
		return ErrWritesLocked
	}
	if row.CancelRequestedAt.Valid {
		return errcode.WORK003
	}
	if !slices.Contains([]sqlgen.OperationPhase{sqlgen.OperationPhaseQueued, sqlgen.OperationPhaseResolve,
		sqlgen.OperationPhaseBuild, sqlgen.OperationPhasePublish}, row.Phase) {
		return errcode.PLAN003
	}
	status, err := db.loadScopedDeployment(ctx, sqlgen.LoadScopedHeldDeploymentParams{
		OrgID: db.org(), ID: rowID(job), InstallationID: postgresID(job.Scope.InstallationID),
		ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID,
	})
	if err != nil {
		return lookupError(err)
	}
	if status.PrincipalRevoked || (status.ActorKind == "ai" && status.AiWriteDisabled) || status.AcceptedPolicy != status.CurrentPolicy {
		return errcode.PLAN003
	}
	current, err := db.queries.ReadDeploymentSource(ctx, sqlgen.ReadDeploymentSourceParams{
		OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, ID: row.SubjectID, RegistryID: postgresID(job.Source.Registry),
	})
	if err != nil {
		return sourceLookup(err)
	}
	approved.source = current
	if err := db.revalidateSupplyReview(ctx, *approved); err != nil {
		return err
	}
	if job.Source.Git == nil {
		return nil
	}
	return db.loadSupplyBuild(ctx, approved)
}

func rowID(job ports.SupplyJob) pgtype.UUID {
	return postgresID(work.ID(job.Ref.Operation))
}

func (db *tenantTx) revalidateSupplyReview(ctx context.Context, approved approvedSupply) error {
	job, intent := approved.job, approved.review.Intent
	var input deploy.Request
	if git := job.Source.Git; git != nil {
		input.Git = &deploy.GitInput{SourceSHA: git.Revision.Commit, BuildPoolRef: &git.Pool}
	} else {
		input.OCI = &deploy.OCIInput{Digest: "sha256:" + job.Source.Image.String()}
	}
	source, err := db.deploymentSource(ctx, job.Application, approved.source, input)
	if err != nil {
		return err
	}
	if !sameDeploymentSource(intent.Source, &source) {
		return errcode.PLAN003
	}
	snapshot, err := db.deploymentSnapshot(ctx, job.Application, work.ID{}, supplyPlacementIDs(intent.Placements), nil, &source)
	if err != nil {
		return err
	}
	if snapshot.Generation != work.Generation(unsignedCounter(approved.row.PlanBaseGeneration)) || !sameDeploymentIntent(db.deploymentIntent, intent) {
		return errcode.PLAN003
	}
	review, err := deploy.Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return err
	}
	current, err := review.Digest()
	if err != nil {
		return err
	}
	before, err := approved.review.Review.Digest()
	if err != nil || current != before {
		return errcode.New(errcode.PLAN003, err)
	}
	return nil
}

func (db *tenantTx) loadSupplyBuild(ctx context.Context, approved *approvedSupply) error {
	job := &approved.job
	rows, err := db.queries.ReadSupplyBuildEvidence(ctx, sqlgen.ReadSupplyBuildEvidenceParams{
		OrgID: db.org(), OperationID: rowID(*job),
	})
	if err != nil {
		return databaseError("could not read independent builder evidence", err)
	}
	if len(rows) == 0 {
		return nil
	}
	git, evidence := job.Source.Git, rows[0]
	if len(rows) != 1 || work.ID(git.Revision.Source) != evidence.SourceID.Bytes ||
		string(git.Revision.Ref) != evidence.ApprovedRef || git.Revision.Commit != evidence.VerifiedCommit ||
		!slices.ContainsFunc(git.Builders, func(member ports.BuildMember) bool { return member.Server == evidence.ServerID.Bytes }) ||
		digestValue(evidence.EvidenceImageDigest) == (work.Digest{}) {
		return errcode.WORK001
	}
	approved.evidence, job.VerifiedBuild = &evidence, evidence.ID.Bytes
	return nil
}

func (s SupplyIntake) verifySupplyResult(approved approvedSupply, result ports.SupplyResult) (work.Digest, []string, error) {
	job := approved.job
	if job.Source.Git != nil {
		if result.OCI != nil || approved.evidence == nil || result.VerifiedBuild != job.VerifiedBuild {
			return work.Digest{}, nil, errcode.WORK001
		}
		return digestValue(approved.evidence.EvidenceImageDigest), []string{job.Source.Git.Platform}, nil
	}
	if result.OCI == nil || result.VerifiedBuild != (work.ID{}) || s.verifier == nil ||
		!validOCIPlatforms(result.OCI.Platforms) {
		return work.Digest{}, nil, errcode.WORK001
	}
	if err := s.verifier.VerifyOCI(job, *result.OCI); err != nil {
		return work.Digest{}, nil, err
	}
	platforms := slices.Clone(result.OCI.Platforms)
	slices.Sort(platforms)
	return job.Source.Image, platforms, nil
}

func validOCIPlatforms(platforms []string) bool {
	return len(platforms) > 0 && len(platforms) <= 2 &&
		!slices.ContainsFunc(platforms, func(platform string) bool { return platform != "linux/amd64" && platform != "linux/arm64" }) &&
		(len(platforms) == 1 || platforms[0] != platforms[1])
}

func (s *Store) HasSupplyApproval(ctx context.Context, notice ports.DispatchNotice, worker ports.Principal) (bool, error) {
	org, op := postgresID(notice.OrganizationID), postgresID(work.ID(notice.OperationID))
	var approved, held bool
	err := s.inWorkerTx(ctx, notice.OrganizationID, func(tx pgx.Tx, queries *sqlgen.Queries) error {
		var project, environment pgtype.UUID
		err := tx.QueryRow(ctx, `
SELECT op.project_id,op.environment_id
FROM operations op JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(op.org_id,op.plan_id,op.plan_digest)
WHERE op.org_id=$1 AND op.id=$2 AND op.trust_generation=$3 AND op.action='planAppDeploy' AND p.phase='Applied'
  AND p.sanitized_diff->0->'Intent'->'Source' IS NOT NULL`,
			org, op, signedStepGeneration(uint64(notice.TrustGeneration))).Scan(&project, &environment)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not check source deployment recipe", err)
		}
		approved = true
		scope, err := model.NewTenantScope(worker, work.ScopeEnvironment, model.ScopeRef{
			InstallationID: s.installation, OrganizationID: notice.OrganizationID, ProjectID: project.Bytes, EnvironmentID: environment.Bytes,
		})
		if err != nil {
			return err
		}
		db := tenantTx{queries: queries, session: session{scope: scope}}
		params := sqlgen.LoadScopedHeldDeploymentParams{
			OrgID: org, ID: op, InstallationID: postgresID(s.installation), ProjectID: project, EnvironmentID: environment,
		}
		row, err := db.loadScopedDeployment(ctx, params)
		if err != nil {
			return databaseError("could not revalidate source deployment approval", err)
		}
		if reason := rolloutHoldReason(row); reason != "" {
			held = true
			return holdRevokedRollout(ctx, queries, params, reason)
		}
		return nil
	})
	if err == nil && held {
		err = errcode.WORK002
	}
	return approved, err
}
