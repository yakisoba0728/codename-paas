package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// encodeRunBuildSource stores the API-approved source separately from the display diff.
func encodeRunBuildSource(source *ports.DeploymentSource) ([]byte, error) {
	if source == nil || source.Git == nil {
		return nil, nil
	}
	return json.Marshal(source)
}

func sameDeploymentSource(a, b *ports.DeploymentSource) bool {
	return reflect.DeepEqual(a, b)
}

func (db *tenantTx) reviewDeploymentGitBranch(ctx context.Context, app specApplication, sourceID pgtype.UUID) error {
	if app.Source.Git == nil || !sourceID.Valid {
		return nil
	}
	source, err := db.queries.LockSpecGitSource(ctx, sqlgen.LockSpecGitSourceParams{OrgID: db.org(), ID: sourceID})
	if err != nil {
		return sourceLookup(err)
	}
	if !validate.SameGitBranch(app.Source.Git.Ref, source.ApprovedBranch) {
		return errcode.REQ006
	}
	return nil
}

func (db *tenantTx) planSourceDeployment(ctx context.Context, app work.ID, input deploy.Request) (deploy.Snapshot, error) {
	ref := db.session.scope.Ref()
	params := sqlgen.ReadDeploymentSourceParams{OrgID: db.org(), ProjectID: postgresID(ref.ProjectID),
		EnvironmentID: postgresID(ref.EnvironmentID), ID: postgresID(app)}
	if input.OCI != nil && input.OCI.RegistryRef != nil {
		params.RegistryID = postgresID(*input.OCI.RegistryRef)
	}
	row, err := db.queries.ReadDeploymentSource(ctx, params)
	if err != nil {
		return deploy.Snapshot{}, sourceLookup(err)
	}
	source, err := db.deploymentSource(ctx, app, row, input)
	if err != nil {
		return deploy.Snapshot{}, err
	}
	if source.Git != nil {
		revision := source.Git.Revision
		observed, err := db.queries.DeploymentCommitObserved(ctx, sqlgen.DeploymentCommitObservedParams{
			OrgID: db.org(), SourceID: postgresID(work.ID(revision.Source)), SourceRef: string(revision.Ref), HeadSha: revision.Commit,
		})
		if err != nil {
			return deploy.Snapshot{}, databaseError("could not verify observed deployment commit", err)
		}
		if !observed {
			return deploy.Snapshot{}, errcode.RUN002
		}
	}
	return db.deploymentSnapshot(ctx, app, work.ID{}, input.PlacementRefs, nil, &source)
}

func (db *tenantTx) deploymentSource(ctx context.Context, app work.ID, row sqlgen.ReadDeploymentSourceRow,
	input deploy.Request) (ports.DeploymentSource, error) {
	if row.RegistryGeneration <= 0 {
		return ports.DeploymentSource{}, errcode.PLATFORM001
	}
	source := ports.DeploymentSource{
		Registry: row.RegistryID.Bytes, RegistryGeneration: work.Generation(row.RegistryGeneration),
		Repository: row.Origin + "/" + row.Repository, PullCredential: row.PullVersionID.Bytes, PushCredential: row.PushVersionID.Bytes,
	}
	if input.OCI != nil {
		value, ok := strings.CutPrefix(input.OCI.Digest, "sha256:")
		written, err := hex.Decode(source.Image[:], []byte(value))
		if !ok || err != nil || written != len(source.Image) || source.Image == (work.Digest{}) {
			return ports.DeploymentSource{}, errcode.REQ006
		}
	} else {
		if input.Git == nil || !row.SourceID.Valid || row.SourceGeneration <= 0 || !row.SourceUsable || !row.PushVersionID.Valid {
			return ports.DeploymentSource{}, errcode.RUN002
		}
		git, err := db.deploymentGitSource(ctx, row, *input.Git)
		if err != nil {
			return ports.DeploymentSource{}, err
		}
		source.Git = &git
	}
	secrets, err := db.supplySecrets(ctx, app, source.Git)
	source.Secrets = secrets
	return source, err
}

func (db *tenantTx) deploymentGitSource(ctx context.Context, row sqlgen.ReadDeploymentSourceRow,
	input deploy.GitInput) (ports.DeploymentGitSource, error) {
	installation, installErr := strconv.ParseInt(row.GithubInstallationID.String, 10, 64)
	repository, repoErr := strconv.ParseInt(row.RepositoryID.String, 10, 64)
	if installErr != nil || repoErr != nil || installation <= 0 || repository <= 0 {
		return ports.DeploymentGitSource{}, errcode.RUN002
	}
	ref := row.ApprovedBranch.String
	if !strings.HasPrefix(ref, "refs/heads/") {
		ref = "refs/heads/" + ref
	}
	params := sqlgen.ReadDeploymentBuildPoolsParams{OrgID: db.org()}
	if input.BuildPoolRef != nil {
		params.PoolID = postgresID(*input.BuildPoolRef)
	}
	pools, err := db.queries.ReadDeploymentBuildPools(ctx, params)
	if err != nil {
		return ports.DeploymentGitSource{}, databaseError("could not select deployment build pool", err)
	}
	if len(pools) != 1 || pools[0].Generation <= 0 {
		return ports.DeploymentGitSource{}, errcode.RUN002
	}
	pool := pools[0]
	members, err := db.queries.ReadDeploymentBuilders(ctx, sqlgen.ReadDeploymentBuildersParams{OrgID: db.org(), PoolID: pool.ID})
	if err != nil {
		return ports.DeploymentGitSource{}, databaseError("could not select approved builders", err)
	}
	if len(members) == 0 || len(members) > 100 {
		return ports.DeploymentGitSource{}, errcode.RUN002
	}
	builders := make([]ports.BuildMember, 0, len(members))
	for _, member := range members {
		if member.Generation <= 0 {
			return ports.DeploymentGitSource{}, errcode.PLATFORM001
		}
		builders = append(builders, ports.BuildMember{Server: member.ID.Bytes, Generation: work.Generation(member.Generation)})
	}
	git := ports.DeploymentGitSource{
		Revision:   ports.SourceRevision{Source: ports.SourceConnectionRef(row.SourceID.Bytes), Ref: ports.ApprovedGitRef(ref), Commit: input.SourceSHA},
		Generation: work.Generation(unsignedCounter(row.SourceGeneration)), Installation: installation, Repository: repository, AppKey: row.PrivateKeyVersionID.Bytes,
		Pool: pool.ID.Bytes, PoolGeneration: work.Generation(unsignedCounter(pool.Generation)), Platform: "linux/" + pool.Architecture,
		MaxConcurrent: int(pool.MaxConcurrent), Builders: builders,
	}
	return git, loadDockerfileInput(row.Spec, &git)
}

func loadDockerfileInput(spec []byte, git *ports.DeploymentGitSource) error {
	var app struct {
		Source struct {
			Git struct{ Context, URL string }
		}
		Build ports.DockerfileInput
	}
	if json.Unmarshal(spec, &app) != nil {
		return errcode.PLATFORM001
	}
	git.ClaimedURL = app.Source.Git.URL
	git.Build = app.Build
	git.Build.Context = app.Source.Git.Context
	return nil
}

func sourceLookup(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.RUN002
	}
	return databaseError("could not read registered deployment source", err)
}

func supplyPlacementIDs(selected []pgtype.UUID) []work.ID {
	placements := make([]work.ID, 0, len(selected))
	for _, id := range selected {
		placements = append(placements, id.Bytes)
	}
	return placements
}
