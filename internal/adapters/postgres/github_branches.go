package postgres

import (
	"context"
	"strconv"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type WorkerGitHubBranch struct {
	Source                   ports.SourceConnectionRef
	Ref                      ports.ApprovedGitRef
	Installation, Repository int64
}

func (s *Store) WorkerGitHubBranches(ctx context.Context, org, key ports.ID, app string, source ports.SourceConnectionRef) ([]WorkerGitHubBranch, error) {
	var branches []WorkerGitHubBranch
	err := s.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		rows, err := q.ReadWorkerGitHubBranches(ctx, sqlgen.ReadWorkerGitHubBranchesParams{
			OrgID: postgresID(org), InstallationID: postgresID(s.installation), GithubAppID: app, PrivateKeyVersionID: postgresID(key),
			SourceID: postgresID(ports.ID(source)),
		})
		if err != nil {
			return databaseError("could not read approved GitHub branches", err)
		}
		for _, row := range rows {
			installation, installErr := strconv.ParseInt(row.GithubInstallationID, 10, 64)
			repository, repoErr := strconv.ParseInt(row.RepositoryID, 10, 64)
			if installErr != nil || repoErr != nil || !validate.ApprovedGitBranch(row.ApprovedBranch) || installation <= 0 || repository <= 0 {
				return errcode.PLATFORM001
			}
			branches = append(branches, WorkerGitHubBranch{Source: ports.SourceConnectionRef(row.ID.Bytes), Ref: ports.ApprovedGitRef("refs/heads/" + strings.TrimPrefix(row.ApprovedBranch, "refs/heads/")),
				Installation: installation, Repository: repository})
		}
		return nil
	})
	return branches, err
}
