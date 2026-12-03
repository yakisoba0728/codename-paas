package postgres

import (
	"context"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

type RegistryCollection struct {
	store        *Store
	org, account work.ID
	repository   string
}

// NewRegistryCollection binds collection to an exclusively managed registry repository.
func (s *Store) NewRegistryCollection(org, account work.ID, repository string) (RegistryCollection, error) {
	if s.QueuePool() == nil || org == (work.ID{}) || account == (work.ID{}) || repository == "" {
		return RegistryCollection{}, errcode.REQ006
	}
	return RegistryCollection{store: s, org: org, account: account, repository: repository}, nil
}

func (c RegistryCollection) Candidates(ctx context.Context) ([]work.Digest, error) {
	var result []work.Digest
	err := c.inRepository(ctx, func(q *sqlgen.Queries) error {
		rows, err := q.ListRegistryCollectionCandidates(ctx, sqlgen.ListRegistryCollectionCandidatesParams{
			OrgID: postgresID(c.org), RegistryID: postgresID(c.account),
		})
		if err != nil {
			return databaseError("could not list registry collection candidates", err)
		}
		for _, row := range rows {
			if len(row) != len(work.Digest{}) || work.Digest(row) == (work.Digest{}) {
				return errcode.PLATFORM001
			}
			result = append(result, work.Digest(row))
		}
		return nil
	})
	return result, err
}

func (c RegistryCollection) inRepository(ctx context.Context, run func(*sqlgen.Queries) error) error {
	return c.store.inWorkerTx(ctx, c.org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.ReadCollectionRepository(ctx, sqlgen.ReadCollectionRepositoryParams{
			OrgID: postgresID(c.org), ID: postgresID(c.account), InstallationID: postgresID(c.store.installation),
		})
		if err != nil {
			return lookupError(err)
		}
		if row.Origin+"/"+row.Repository != c.repository {
			return errcode.RES002
		}
		return run(q)
	})
}

// WithDigest reserves an unreferenced manifest durably before deleting it. The
// claim survives a lost response and bars new references until deletion is retried.
func (c RegistryCollection) WithDigest(ctx context.Context, digest work.Digest, remove func(context.Context) error) error {
	if digest == (work.Digest{}) || remove == nil {
		return errcode.REQ006
	}
	args := sqlgen.LockRegistryDigestParams{OrgID: postgresID(c.org), RegistryID: postgresID(c.account), Digest: digest[:]}
	var deleted bool
	err := c.withDigestLock(ctx, args, func(q *sqlgen.Queries, state sqlgen.ReadRegistryCollectionStateRow) error {
		deleted = state.Deleted && !state.Known
		if deleted {
			return nil
		}
		return databaseError("could not reserve registry collection", q.ClaimRegistryCollection(ctx, sqlgen.ClaimRegistryCollectionParams(args)))
	})
	if err != nil || deleted {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.withDigestLock(ctx, args, func(q *sqlgen.Queries, state sqlgen.ReadRegistryCollectionStateRow) error {
		if state.Deleted {
			return nil
		}
		if err := remove(ctx); err != nil {
			return err
		}
		count, err := q.CompleteRegistryCollection(ctx, sqlgen.CompleteRegistryCollectionParams(args))
		if err := affected("could not record registry collection", count, err); err != nil {
			return err
		}
		// Each application that submitted the digest holds its own row.
		count, err = q.RemoveCollectedArtifacts(ctx, sqlgen.RemoveCollectedArtifactsParams(args))
		return affected("could not remove collected artifacts", min(count, 1), err)
	})
}

func (c RegistryCollection) withDigestLock(ctx context.Context, args sqlgen.LockRegistryDigestParams,
	run func(*sqlgen.Queries, sqlgen.ReadRegistryCollectionStateRow) error) error {
	return c.inRepository(ctx, func(q *sqlgen.Queries) error {
		if err := q.LockRegistryDigest(ctx, args); err != nil {
			return databaseError("could not lock registry digest", err)
		}
		state, err := q.ReadRegistryCollectionState(ctx, sqlgen.ReadRegistryCollectionStateParams(args))
		if err != nil {
			return databaseError("could not verify registry references", err)
		}
		if state.Protected || (!state.Known && !state.Deleted) {
			return errcode.RES002
		}
		return run(q, state)
	})
}
