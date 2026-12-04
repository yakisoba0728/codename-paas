package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type DeploymentStore struct{ SourceIntake bool }

var _ deploy.DeploymentRows = DeploymentStore{}

type deploymentIntent struct {
	Revision   work.ID
	Placements []pgtype.UUID
	Source     *ports.DeploymentSource `json:",omitempty"`
	Pull       registryPullApproval    `json:",omitzero"`
}

type storedDeployment struct {
	Review      deploy.Review
	Intent      deploymentIntent
	Differences []ports.PlanDifferenceRecord `json:",omitempty"`
}

func deployTx(tx ports.TenantTx, ref model.ScopeRef) (*tenantTx, error) {
	db, err := apiTenantTx(tx, ref)
	if err != nil || db.session.scope.Kind() != work.ScopeEnvironment {
		return nil, ErrTenantScope
	}
	return db, nil
}

func (s DeploymentStore) ResolveDeployment(ctx context.Context, tx ports.TenantTx, resource ports.ScopedResource, input deploy.Request) (deploy.Snapshot, error) {
	db, err := deployTx(tx, resource.Scope)
	if err != nil {
		return deploy.Snapshot{}, err
	}
	app := resource.Resource.ID
	pinned, err := db.reviewDeploymentBinding(ctx, app, input)
	if err != nil {
		return deploy.Snapshot{}, err
	}
	if input.OCI != nil && pinned != (work.Digest{}) && input.OCI.Digest != "sha256:"+pinned.String() {
		return deploy.Snapshot{}, errcode.REQ006
	}
	snapshot, err := s.resolveDeployment(ctx, db, app, input)
	if err == nil && pinned != (work.Digest{}) && snapshot.Desired.Image != pinned {
		return deploy.Snapshot{}, errcode.REQ006
	}
	return snapshot, err
}

func (s DeploymentStore) resolveDeployment(ctx context.Context, db *tenantTx, app work.ID, input deploy.Request) (deploy.Snapshot, error) {
	revision, err := db.deploymentRevision(ctx, app, input)
	if err == nil {
		return db.resolveRevisionDeployment(ctx, app, revision, input.PlacementRefs)
	}
	if !s.SourceIntake || (!errors.Is(err, errcode.RUN001) && !errors.Is(err, errcode.RUN002)) {
		return deploy.Snapshot{}, err
	}
	return db.planSourceDeployment(ctx, app, input)
}

// reviewDeploymentBinding checks the current source, registry and digest before a new deployment.
// Rollback resolves its historical revision directly.
func (db *tenantTx) reviewDeploymentBinding(ctx context.Context, app work.ID, input deploy.Request) (work.Digest, error) {
	ref := db.session.scope.Ref()
	row, err := db.queries.LockDeployApplication(ctx, sqlgen.LockDeployApplicationParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ID: postgresID(app),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return work.Digest{}, errcode.RES001
	}
	if err != nil {
		return work.Digest{}, databaseError("could not read the application image", err)
	}
	var spec specApplication
	if json.Unmarshal(row.Spec, &spec) != nil {
		return work.Digest{}, errcode.PLATFORM001
	}
	if err := db.reviewDeploymentGitBranch(ctx, spec, row.SourceID); err != nil {
		return work.Digest{}, err
	}
	if input.OCI != nil && (!row.RegistryID.Valid || input.OCI.RegistryRef != nil && *input.OCI.RegistryRef != row.RegistryID.Bytes) {
		return work.Digest{}, errcode.REQ006
	}
	if input.RevisionRef != nil && spec.Source.Image != "" {
		if !row.RegistryID.Valid {
			return work.Digest{}, errcode.REQ006
		}
		matches, err := db.queries.DeploymentRevisionMatchesRegistry(ctx, sqlgen.DeploymentRevisionMatchesRegistryParams{
			OrgID: db.org(), ApplicationID: postgresID(app), ID: postgresID(*input.RevisionRef), RegistryID: row.RegistryID,
		})
		if err != nil {
			return work.Digest{}, databaseError("could not check the revision registry", err)
		}
		if !matches {
			return work.Digest{}, errcode.REQ006
		}
	}
	var pinned work.Digest
	image, err := validate.RegistryImage(spec.Source.Image)
	if err != nil || image.Digest == "" {
		return pinned, nil
	}
	if written, err := hex.Decode(pinned[:], []byte(image.Digest)); err != nil || written != len(pinned) {
		return work.Digest{}, errcode.PLATFORM001
	}
	return pinned, nil
}

func (db *tenantTx) deploymentRevision(ctx context.Context, app work.ID, input deploy.Request) (work.ID, error) {
	ref := db.session.scope.Ref()
	org, project, environment, application := db.org(), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(app)
	var revision pgtype.UUID
	var err error
	switch {
	case input.RevisionRef != nil:
		return *input.RevisionRef, nil
	case input.OCI != nil:
		digest, decodeErr := hex.DecodeString(strings.TrimPrefix(input.OCI.Digest, "sha256:"))
		if decodeErr != nil || len(digest) != len(work.Digest{}) {
			return work.ID{}, errcode.REQ006
		}
		var registry pgtype.UUID
		if input.OCI.RegistryRef != nil {
			registry = postgresID(*input.OCI.RegistryRef)
		}
		revision, err = db.queries.ResolveRegisteredImageRevision(ctx, sqlgen.ResolveRegisteredImageRevisionParams{
			OrgID: org, ProjectID: project, EnvironmentID: environment, ID: application, RegistryID: registry, ImageDigest: digest,
		})
	case input.Git != nil && input.Git.BuildPoolRef == nil:
		revision, err = db.queries.ResolveObservedGitRevision(ctx, sqlgen.ResolveObservedGitRevisionParams{
			OrgID: org, ProjectID: project, EnvironmentID: environment, ID: application, CommitSha: input.Git.SourceSHA,
		})
	default:
		return work.ID{}, errcode.RUN001
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return work.ID{}, errcode.RUN002
	}
	return revision.Bytes, databaseError("could not resolve trusted deployment revision", err)
}

func (db *tenantTx) resolveRevisionDeployment(ctx context.Context, app, revision work.ID, placementIDs []work.ID) (deploy.Snapshot, error) {
	return db.resolveRevisionRollout(ctx, app, revision, placementIDs, nil)
}

func (db *tenantTx) resolveRevisionRollout(ctx context.Context, app, revision work.ID, placementIDs []work.ID,
	scale *int32) (deploy.Snapshot, error) {
	return db.deploymentSnapshot(ctx, app, revision, placementIDs, scale, nil)
}

func (db *tenantTx) deploymentSnapshot(ctx context.Context, app, revision work.ID, placementIDs []work.ID,
	scale *int32, source *ports.DeploymentSource) (deploy.Snapshot, error) {
	scope := db.session.scope.Ref()
	org, application := postgresID(scope.OrganizationID), postgresID(app)
	lock, err := db.queries.LockDeployApplication(ctx, sqlgen.LockDeployApplicationParams{
		OrgID: org, ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID), ID: application,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return deploy.Snapshot{}, errcode.RES001
	}
	if err != nil {
		return deploy.Snapshot{}, databaseError("could not lock deployment application", err)
	}
	if lock.Generation <= 0 {
		return deploy.Snapshot{}, errcode.PLATFORM001
	}
	wanted := make([]pgtype.UUID, 0, len(placementIDs))
	for _, id := range placementIDs {
		wanted = append(wanted, postgresID(id))
	}
	placements, err := db.queries.ReadDeployPlacements(ctx, sqlgen.ReadDeployPlacementsParams{
		OrgID: org, ApplicationID: application, Ids: wanted,
	})
	if err != nil {
		return deploy.Snapshot{}, databaseError("could not read deployment placements", err)
	}
	if err := db.reviewRolloutPlacements(ctx, application, lock.Spec, revision, placements, len(wanted), scale); err != nil {
		return deploy.Snapshot{}, err
	}
	groups := make([]pgtype.UUID, 0, len(placements))
	selected := make([]pgtype.UUID, 0, len(placements))
	mayLoseData := false
	for _, placement := range placements {
		if placement.DesiredReplicas == 0 {
			return deploy.Snapshot{}, errcode.RUN002
		}
		groups = append(groups, placement.GroupID)
		selected = append(selected, placement.ID)
		statefulReplacement := placement.Availability == "stateful" && placement.ActiveRevisionID.Valid && placement.ActiveRevisionID.Bytes != revision
		mayLoseData = mayLoseData || statefulReplacement
	}
	if _, err := db.dockerRouteShifts(ctx, application, selected, false); err != nil {
		return deploy.Snapshot{}, err
	}
	targets, err := db.queries.ReadDeployTargetVersions(ctx, sqlgen.ReadDeployTargetVersionsParams{OrgID: org, Groups: groups})
	if err != nil {
		return deploy.Snapshot{}, databaseError("could not read deployment target generations", err)
	}
	if len(targets) == 0 || len(targets) > 500 {
		return deploy.Snapshot{}, errcode.RUN002
	}
	current, desired, artifacts, err := db.deployVectors(ctx, org, application, revision, placements[0].ActiveRevisionID, lock.Generation, source)
	if err != nil {
		return deploy.Snapshot{}, err
	}
	pull, err := db.reviewPrivatePull(ctx, placements, artifacts, source)
	if err != nil {
		return deploy.Snapshot{}, err
	}
	fingerprint, err := json.Marshal(struct {
		AppDigest  []byte
		Revision   work.ID
		Placements []sqlgen.ReadDeployPlacementsRow
		Targets    []sqlgen.ReadDeployTargetVersionsRow
		Artifacts  []sqlgen.ResolveDeployRevisionRow
		Source     *ports.DeploymentSource `json:",omitempty"`
		Pull       registryPullApproval    `json:",omitzero"`
	}{lock.SpecDigest, revision, placements, targets, artifacts, source, pull})
	if err != nil {
		return deploy.Snapshot{}, err
	}
	stages := deploymentStages(source)
	steps := make([]deploy.Step, 0, len(stages))
	for _, stage := range stages {
		step := deploy.Step{
			Stage: stage, EffectDigest: sha256.Sum256(append([]byte("codename/deployment/"+stage+"/v1\x00"), fingerprint...)),
			MayLoseData: stage == deploy.Shift && mayLoseData,
		}
		steps = append(steps, step)
	}
	db.deploymentIntent = deploymentIntent{Revision: revision, Placements: selected, Source: source, Pull: pull}
	return deploy.Snapshot{Generation: work.Generation(lock.Generation), Base: current, Desired: desired, Steps: steps}, nil
}

func deploymentStages(source *ports.DeploymentSource) []deploy.Stage {
	stages := []deploy.Stage{deploy.Prepare, deploy.Verify, deploy.Shift, deploy.Drain}
	if source == nil {
		return stages
	}
	prefix := []deploy.Stage{deploy.Resolve, deploy.Publish}
	if source.Git != nil {
		prefix = []deploy.Stage{deploy.Resolve, deploy.Build, deploy.Publish}
	}
	return append(prefix, stages...)
}

func applyScaleReview(placements []sqlgen.ReadDeployPlacementsRow, wanted int, scale *int32) error {
	if len(placements) == 0 || len(placements) > 100 || wanted != 0 && wanted != len(placements) {
		return errcode.RUN002
	}
	if scale == nil {
		return nil
	}
	if len(placements) != 1 || *scale <= 0 {
		return errcode.RUN002
	}
	placements[0].DesiredReplicas = *scale
	return nil
}

func (db *tenantTx) deployVectors(ctx context.Context, org, app pgtype.UUID, revision work.ID, active pgtype.UUID,
	generation int64, source *ports.DeploymentSource) (deploy.Vector, deploy.Vector, []sqlgen.ResolveDeployRevisionRow, error) {
	base := deploy.Vector{}
	desired := deploy.Vector{}
	if generation <= 0 {
		return base, desired, nil, errcode.PLATFORM001
	}
	base.Config, desired.Config = work.Generation(generation), work.Generation(generation)
	routes, err := db.queries.ReadDeployRoutes(ctx, sqlgen.ReadDeployRoutesParams{OrgID: org, ApplicationID: app})
	if err != nil {
		return base, desired, nil, databaseError("could not read deployment routes", err)
	}
	base.Routes = make(map[work.ID]deploy.RouteVersion, len(routes))
	for _, route := range routes {
		if route.RouteGeneration <= 0 {
			return base, desired, nil, errcode.PLATFORM001
		}
		base.Routes[route.ID.Bytes] = deploy.RouteVersion{Generation: work.Generation(route.RouteGeneration), Public: route.ExposureMode != ""}
	}
	desired.Routes = base.Routes
	if active.Valid {
		if _, err := db.revisionVector(ctx, org, app, active, &base); err != nil {
			return base, desired, nil, err
		}
	}
	if source != nil {
		desired.Image = source.Image
		desired.Secrets = make(map[work.ID]work.Generation, len(source.Secrets))
		for _, secret := range source.Secrets {
			if known := desired.Secrets[secret.Binding.SecretID]; known != 0 && known != secret.Generation {
				return base, desired, nil, errcode.RUN002
			}
			desired.Secrets[secret.Binding.SecretID] = secret.Generation
		}
		if source.Git != nil {
			desired.Source = source.Git.Generation
		}
		return base, desired, nil, nil
	}
	artifacts, err := db.revisionVector(ctx, org, app, postgresID(revision), &desired)
	return base, desired, artifacts, err
}

func (db *tenantTx) revisionVector(ctx context.Context, org, app, revision pgtype.UUID, out *deploy.Vector) ([]sqlgen.ResolveDeployRevisionRow, error) {
	artifacts, err := db.queries.ResolveDeployRevision(ctx, sqlgen.ResolveDeployRevisionParams{OrgID: org, ApplicationID: app, ID: revision})
	if err != nil {
		return nil, databaseError("could not load revision artifact", err)
	}
	if len(artifacts) != 1 || len(artifacts[0].ADigest) != len(work.Digest{}) || artifacts[0].SourceGeneration < 0 {
		return nil, errcode.RUN002
	}
	out.Image = work.Digest(artifacts[0].ADigest)
	out.Source = work.Generation(unsignedCounter(artifacts[0].SourceGeneration))
	secrets, err := db.queries.ReadDeploySecrets(ctx, sqlgen.ReadDeploySecretsParams{OrgID: org, RevisionID: revision})
	if err != nil {
		return nil, databaseError("could not load revision secret versions", err)
	}
	out.Secrets = make(map[work.ID]work.Generation, len(secrets))
	for _, secret := range secrets {
		if secret.VersionNo <= 0 || out.Secrets[secret.SecretID.Bytes] != 0 {
			return nil, errcode.RUN002
		}
		out.Secrets[secret.SecretID.Bytes] = work.Generation(secret.VersionNo)
	}
	return artifacts, nil
}

func (DeploymentStore) InsertReview(_ context.Context, tx ports.TenantTx, id model.PlanID, review deploy.Review) error {
	db, err := deployTx(tx, tx.Session().Scope().Ref())
	if err != nil {
		return err
	}
	if db.pendingPlan.ID != id || (db.deploymentIntent.Revision == (work.ID{}) && db.deploymentIntent.Source == nil) {
		return errcode.PLAN003
	}
	db.stagedReview = storedDeployment{Review: review, Intent: db.deploymentIntent}
	return nil
}

func (s DeploymentStore) DeploymentReview(ctx context.Context, tx ports.TenantTx, id model.PlanID) (deploy.Review, error) {
	value, err := s.readReview(ctx, tx, id)
	return value.Review, err
}

func (DeploymentStore) readReview(ctx context.Context, tx ports.TenantTx, id model.PlanID) (storedDeployment, error) {
	db, err := deployTx(tx, tx.Session().Scope().Ref())
	if err != nil {
		return storedDeployment{}, err
	}
	data, err := db.queries.ReadStoredReleaseReview(ctx, sqlgen.ReadStoredReleaseReviewParams{
		OrgID: postgresID(db.session.scope.Ref().OrganizationID), ID: postgresID(work.ID(id)),
	})
	if err != nil {
		return storedDeployment{}, rowError("could not load deployment review", err)
	}
	var rows []storedDeployment
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) != 1 {
		return storedDeployment{}, errcode.PLATFORM001
	}
	return rows[0], nil
}

func (s DeploymentStore) AcceptDeployment(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan,
	resource ports.ScopedResource, review deploy.Review) error {
	db, err := deployTx(tx, plan.Scope)
	if err != nil {
		return err
	}
	stored, err := s.readReview(ctx, tx, plan.ID)
	if err != nil {
		return err
	}
	digest, err := stored.Review.Digest()
	if err != nil {
		return err
	}
	expected, err := review.Digest()
	if err != nil || digest != expected || plan.BaseGeneration >= math.MaxInt64 ||
		!sameDeploymentIntent(stored.Intent, db.deploymentIntent) {
		return errcode.PLAN003
	}
	if plan.Action == deploy.Action {
		if err := db.checkSourceDeploymentInProgress(ctx, resource.Resource.ID, plan.ID); err != nil {
			return err
		}
	}
	if err := db.checkReleaseInProgress(ctx, resource.Resource.ID); err != nil {
		return err
	}
	if stored.Intent.Source != nil {
		return nil
	}
	return db.insertRelease(ctx, plan, resource.Resource.ID, stored.Intent)
}

// Source intake approves an operation before there is a release to lock out
// a concurrent deployment. The current apply has already inserted its operation.
func (db *tenantTx) checkSourceDeploymentInProgress(ctx context.Context, application work.ID, incoming model.PlanID) error {
	var busy bool
	err := db.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM operations o
    JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
    WHERE (o.org_id,o.subject_id)=($1,$2)
      AND o.action='planAppDeploy' AND o.plan_id<>$3 AND o.release_id IS NULL
      AND o.phase IN ('Queued','Resolve','Build','Publish','RetryWait','Cancelling')
      AND jsonb_typeof(p.sanitized_diff #> '{0,Intent,Source}')='object'
)`, db.org(), postgresID(application), postgresID(work.ID(incoming))).Scan(&busy)
	if err != nil {
		return databaseError("could not check active source deployments", err)
	}
	if busy {
		return errcode.RES002
	}
	return nil
}

// Deployment review holds the application row lock through approval. A
// second active rollout would advance the application generation and fence the first.
func (db *tenantTx) checkReleaseInProgress(ctx context.Context, application work.ID) error {
	var busy bool
	err := db.raw.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM releases r
    JOIN operations o ON (o.org_id,o.id)=(r.org_id,r.id)
    WHERE (r.org_id,r.application_id)=($1,$2)
      AND o.phase IN ('Queued','Resolve','Build','Publish','Prepare','Verify','Shift','Drain','RetryWait','Cancelling')
)`, db.org(), postgresID(application)).Scan(&busy)
	if err != nil {
		return databaseError("could not check active application releases", err)
	}
	if busy {
		return errcode.RES002
	}
	return nil
}

func sameDeploymentIntent(a, b deploymentIntent) bool {
	if a.Revision != b.Revision || a.Pull != b.Pull || !sameDeploymentSource(a.Source, b.Source) || len(a.Placements) != len(b.Placements) {
		return false
	}
	for i, id := range a.Placements {
		if id != b.Placements[i] {
			return false
		}
	}
	return true
}

func (db *tenantTx) insertRelease(ctx context.Context, plan model.ChangePlan, app work.ID, intent deploymentIntent) error {
	return db.insertReleaseForSubject(ctx, plan, app, app, intent)
}

func (db *tenantTx) insertReleaseForSubject(ctx context.Context, plan model.ChangePlan, subject, app work.ID, intent deploymentIntent) error {
	scope := plan.Scope
	org := postgresID(scope.OrganizationID)
	op, err := db.queries.ReadReleaseForOperation(ctx, sqlgen.ReadReleaseForOperationParams{OrgID: org, PlanID: postgresID(work.ID(plan.ID))})
	if err != nil {
		return rowError("could not load release operation", err)
	}
	if op.SubjectID.Bytes != subject || op.ProjectID.Bytes != scope.ProjectID || op.EnvironmentID.Bytes != scope.EnvironmentID ||
		plan.BaseGeneration >= math.MaxInt64 {
		return errcode.PLAN003
	}
	base := int64(plan.BaseGeneration)
	application := postgresID(app)
	err = db.queries.InsertAcceptedRelease(ctx, sqlgen.InsertAcceptedReleaseParams{
		OrgID: org, ProjectID: op.ProjectID, EnvironmentID: op.EnvironmentID, ApplicationID: application, ID: op.ID,
		RevisionID: postgresID(intent.Revision), Generation: base + 1,
	})
	if err != nil {
		return databaseError("could not accept release", err)
	}
	count, err := db.queries.InsertAcceptedReleasePlacements(ctx, sqlgen.InsertAcceptedReleasePlacementsParams{
		OrgID: org, ApplicationID: application, ReleaseID: op.ID, Ids: intent.Placements,
	})
	if err != nil || count != int64(len(intent.Placements)) {
		return errcode.New(errcode.PLAN003, err)
	}
	count, err = db.queries.AdvanceAcceptedDeployment(ctx, sqlgen.AdvanceAcceptedDeploymentParams{
		OrgID: org, ID: application, PreviousGeneration: base,
	})
	if err := affected("could not advance application generation", count, err); err != nil {
		return err
	}
	count, err = db.queries.AttachAcceptedRelease(ctx, sqlgen.AttachAcceptedReleaseParams{OrgID: org, ID: op.ID, ReleaseID: op.ID})
	if err := affected("could not link the release to its operation", count, err); err != nil {
		return err
	}
	if err := db.approveRegistryPull(ctx, op.ID, intent.Pull); err != nil {
		return err
	}
	if err := db.approveDockerPlacementMembers(ctx, op.ID); err != nil {
		return err
	}
	return db.approveDockerRouteShift(ctx, application, op.ID, intent.Placements)
}

func (s *Store) ReleasePolicyGeneration(ctx context.Context, scope ports.TenantScope) (work.Generation, error) {
	var generation work.Generation
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		ref := scope.Ref()
		value, err := tx.(*tenantTx).queries.ReleasePolicyGeneration(ctx, sqlgen.ReleasePolicyGenerationParams{
			InstallationID: postgresID(ref.InstallationID), OrgID: postgresID(ref.OrganizationID),
			ProjectID: postgresID(ref.ProjectID), ID: postgresID(ref.EnvironmentID),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not read release policy generation", err)
		}
		if value <= 0 {
			return errcode.PLATFORM001
		}
		generation = work.Generation(value)
		return nil
	})
	return generation, err
}

func (s DeploymentStore) Evaluate(ctx context.Context, tx ports.TenantTx, action model.Action,
	resource ports.ScopedResource, input json.RawMessage) (PlanEvaluation, error) {
	if action == deploy.ResolveHeldAction {
		op, err := tx.Operations().Get(ctx, model.OperationID(resource.Resource.ID))
		resource.Resource.Generation = op.Generation
		return PlanEvaluation{Resource: resource, SubjectName: work.ID(op.ID).String(), Risk: model.RiskSensitive}, err
	}
	if action != deploy.Action && action != RollbackAction && action != deploy.RestartAction {
		return PlanEvaluation{}, errcode.AUTH002
	}
	db, err := deployTx(tx, resource.Scope)
	if err != nil {
		return PlanEvaluation{}, err
	}
	ref := resource.Scope
	row, err := db.queries.ReadReleasePlanSubject(ctx, sqlgen.ReadReleasePlanSubjectParams{
		OrgID: postgresID(ref.OrganizationID), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		ID: postgresID(resource.Resource.ID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return PlanEvaluation{}, errcode.RES001
	}
	if err != nil || row.Generation <= 0 {
		return PlanEvaluation{}, errcode.New(errcode.PLATFORM001, err)
	}
	resource.Resource.Generation = work.Generation(row.Generation)
	rule, _ := policy.Lookup(action)
	if action != RollbackAction {
		return PlanEvaluation{Resource: resource, SubjectName: row.Name, Risk: rule.Risk}, nil
	}
	base, err := s.RollbackBoundary(ctx, tx, plans.Boundary{Resource: resource,
		Policy: ports.PolicySnapshot{Risk: rule.Risk}}, input)
	return PlanEvaluation{Resource: base.Resource, SubjectName: row.Name, Risk: base.Policy.Risk, Irreversible: base.Irreversible,
		Changes: base.Changes, DiffDigest: base.DiffDigest}, err
}
