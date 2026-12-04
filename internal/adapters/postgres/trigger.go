package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *Store) GitHubBuildIntake(ids ports.IDSource) AdmitGitHubWork {
	return s.githubBuildIntake(ids, false)
}

func (s *Store) GitHubSourceIntake(ids ports.IDSource) AdmitGitHubWork {
	return s.githubBuildIntake(ids, true)
}

func (s *Store) githubBuildIntake(ids ports.IDSource, materialize bool) AdmitGitHubWork {
	return func(ctx context.Context, txn ports.TenantTx, head ports.GitHubHeadObservation, observationID ports.ID) error {
		tx, ok := txn.(*tenantTx)
		if !ok || tx.store != s || s.role != API || ids == nil || tx.session.scope.Ref().OrganizationID != head.Organization {
			return ErrTenantScope
		}
		if err := tx.lockBuildIntakeTrust(ctx); err != nil {
			return err
		}
		return tx.enqueueTriggeredApps(ctx, ids, head, observationID, materialize)
	}
}

func (tx *tenantTx) lockBuildIntakeTrust(ctx context.Context) error {
	installation := postgresID(tx.session.scope.Ref().InstallationID)
	if err := tx.queries.BindInstallation(ctx, installation); err != nil {
		return databaseError("could not bind build intake installation", err)
	}
	return databaseError("could not lock build intake trust", tx.queries.ShareTrustLock(ctx, installation))
}

func (tx *tenantTx) enqueueTriggeredApps(ctx context.Context, ids ports.IDSource, head ports.GitHubHeadObservation,
	observationID ports.ID, materialize bool) error {
	org := postgresID(head.Organization)
	apps, err := tx.queries.ReadTriggeredApps(ctx, sqlgen.ReadTriggeredAppsParams{
		OrgID: org, SourceID: postgresID(ports.ID(head.Revision.Source)),
	})
	if err != nil {
		return databaseError("could not read registered applications for GitHub head", err)
	}
	if len(apps) == 0 || len(apps) > 100 {
		return errcode.RUN002
	}
	for _, app := range apps {
		if err := tx.enqueueTriggeredBuild(ctx, ids, head, observationID, app, materialize); err != nil {
			return err
		}
	}
	return nil
}

func (tx *tenantTx) enqueueTriggeredBuild(ctx context.Context, ids ports.IDSource, head ports.GitHubHeadObservation,
	observationID ports.ID, app sqlgen.ReadTriggeredAppsRow, materialize bool) error {
	generation, err := tx.lockApplicationGeneration(ctx, app.ID.Bytes)
	if err != nil {
		return err
	}
	if err := tx.checkApplicationIdle(ctx, app.ID.Bytes, true); err != nil {
		if blocker := errcode.BlockingOperation(err); blocker != (work.ID{}) {
			return tx.deferGitHubBuild(ctx, observationID, app.ID.Bytes, blocker)
		}
		return err
	}
	app.Generation = generation
	if err := tx.supersedeDeferredGitHubBuild(ctx, app.ID.Bytes); err != nil {
		return err
	}
	return tx.insertTriggeredBuild(ctx, ids, head, observationID, app, materialize)
}

func (tx *tenantTx) insertTriggeredBuild(ctx context.Context, ids ports.IDSource, head ports.GitHubHeadObservation,
	observationID ports.ID, app sqlgen.ReadTriggeredAppsRow, materialize bool) error {
	if app.TrustGeneration <= 0 || app.Generation <= 0 || app.PolicyGeneration <= 0 {
		return errcode.PLATFORM001
	}
	planID, err := ids.New()
	if err != nil {
		return err
	}
	operation, err := ids.New()
	if err != nil {
		return err
	}
	outbox, err := ids.New()
	if err != nil {
		return err
	}
	input, err := json.Marshal(struct {
		Head ports.SourceRevision `json:"head"`
		App  work.ID              `json:"application"`
	}{Head: head.Revision, App: app.ID.Bytes})
	if err != nil {
		return err
	}
	inputDigest := sha256.Sum256(input)
	diff, review := []byte("[]"), inputDigest
	planDigest := inputDigest
	var buildSource []byte
	if materialize {
		var err error
		diff, buildSource, review, err = tx.triggerSourceReview(ctx, head, app)
		if err != nil {
			return err
		}
		planDigest = sha256.Sum256(append(inputDigest[:], review[:]...))
	}
	actor, org := postgresID(work.ID(tx.session.PrincipalID())), postgresID(head.Organization)
	if err := tx.queries.BindObjectIndex(ctx, postgresID(planID)); err != nil {
		return err
	}
	err = tx.queries.InsertChangePlan(ctx, sqlgen.InsertChangePlanParams{
		OrgID: org, ID: postgresID(planID), ProjectID: app.ProjectID, EnvironmentID: app.EnvironmentID,
		ActorID: actor, ActorKind: "trigger", Action: "planAppDeploy", SubjectKind: "Application", SubjectID: app.ID,
		TypedInput: input, SanitizedDiff: diff, RunbuildSource: buildSource, InputDigest: inputDigest[:], DiffDigest: review[:], PlanDigest: planDigest[:],
		BaseGeneration: app.Generation, BasePolicyGeneration: app.PolicyGeneration, TrustGeneration: app.TrustGeneration,
		Impact: "rebuild", RiskLevel: "change", Phase: "Applied", ChangeCount: 1,
		ResourceFence: int64(0),
		ExpiresAt:     timestamp(time.Now().Add(15 * time.Minute)),
	})
	if err != nil {
		return databaseError("could not write approved GitHub build plan", err)
	}
	if err := tx.queries.IndexPlan(ctx, sqlgen.IndexPlanParams{ID: postgresID(planID), OrgID: org}); err != nil {
		return err
	}
	if err := tx.queries.BindObjectIndex(ctx, postgresID(operation)); err != nil {
		return err
	}
	count, err := tx.queries.InsertTriggeredOperation(ctx, sqlgen.InsertTriggeredOperationParams{
		OrgID: org, ID: postgresID(planID), OperationID: postgresID(operation), ObservationID: postgresID(observationID),
	})
	if err := affected("could not accept GitHub build operation", count, err); err != nil {
		return err
	}
	if err := tx.InsertNotice(ctx, ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: head.Organization, OutboxID: outbox},
		OperationID: ports.OperationID(operation), Step: 1, TrustGeneration: work.Generation(app.TrustGeneration),
	}); err != nil {
		return err
	}
	count, err = tx.queries.RecordOperationAcceptance(ctx, sqlgen.RecordOperationAcceptanceParams{ID: org, ID_2: postgresID(operation)})
	return affected("could not record GitHub build acceptance", count, err)
}

func (tx *tenantTx) triggerSourceReview(ctx context.Context, head ports.GitHubHeadObservation,
	app sqlgen.ReadTriggeredAppsRow) ([]byte, []byte, work.Digest, error) {
	scope := tx.session.scope.Ref()
	scope.ProjectID, scope.EnvironmentID = app.ProjectID.Bytes, app.EnvironmentID.Bytes
	env, err := model.NewTenantScope(tx.session.scope.Subject(), work.ScopeEnvironment, scope)
	if err != nil {
		return nil, nil, work.Digest{}, err
	}
	db := *tx
	db.session.scope = env
	snapshot, err := db.planSourceDeployment(ctx, app.ID.Bytes, deploy.Request{
		BaseGeneration: work.Generation(unsignedCounter(app.Generation)), Git: &deploy.GitInput{SourceSHA: head.Revision.Commit},
	})
	if err != nil {
		return nil, nil, work.Digest{}, err
	}
	if db.deploymentIntent.Source.Git.Revision != head.Revision {
		return nil, nil, work.Digest{}, errcode.RUN002
	}
	review, err := deploy.Analyze(snapshot.Base, snapshot.Desired, snapshot.Steps)
	if err != nil {
		return nil, nil, work.Digest{}, err
	}
	if review.Risk != model.RiskChange || review.Irreversible {
		return nil, nil, work.Digest{}, errcode.AUTH002
	}
	fingerprint, err := review.Digest()
	if err != nil {
		return nil, nil, work.Digest{}, err
	}
	diff, err := json.Marshal([]storedDeployment{{Review: review, Intent: db.deploymentIntent}})
	if err != nil {
		return nil, nil, work.Digest{}, err
	}
	source, err := encodeRunBuildSource(db.deploymentIntent.Source)
	return diff, source, fingerprint, err
}
