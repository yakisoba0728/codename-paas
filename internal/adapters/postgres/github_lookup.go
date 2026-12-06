package postgres

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var webhookHeadSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type AdmitGitHubWork func(context.Context, ports.TenantTx, ports.GitHubHeadObservation, ports.ID) error

func (s *Store) BeginGitHubLookup(ctx context.Context, installation ports.ID, actor ports.Principal,
	key ports.GitHubLookupKey) (ports.GitHubLookupFence, error) {
	var fence ports.GitHubLookupFence
	err := s.withGitHubLookup(ctx, installation, actor, key, func(tx *tenantTx) error {
		row, err := tx.queries.BeginGitHubLookup(ctx, sqlgen.BeginGitHubLookupParams{
			OrgID: tx.org(), SourceID: postgresID(work.ID(key.Source)), SourceRef: string(key.Ref),
			InstallationID: postgresID(installation),
		})
		if err != nil {
			return lookupError(err)
		}
		if !row.LookupPending {
			fence = lookupFence(row.Fence, row.LookupExpiresAt, row.Etag)
		}
		return nil
	})
	return fence, err
}

func (s *Store) AdmitGitHubHead(ctx context.Context, installation ports.ID, actor ports.Principal,
	observation ports.GitHubHeadObservation, ids ports.IDSource, admit AdmitGitHubWork) (ports.GitHubLookupResult, error) {
	return s.admitGitHubHead(ctx, installation, actor, observation, ids, admit, nil, false)
}

func (s *Store) AdmitGitHubBuildHead(ctx context.Context, installation ports.ID, actor ports.Principal,
	observation ports.GitHubHeadObservation, ids ports.IDSource, materialize bool) (ports.GitHubLookupResult, error) {
	return s.admitGitHubHead(ctx, installation, actor, observation, ids, s.githubBuildIntake(ids, materialize),
		func(ctx context.Context, tx *tenantTx) error {
			return tx.retryDeferredGitHubBuilds(ctx, ids, observation, materialize)
		}, true)
}

func (s *Store) admitGitHubHead(ctx context.Context, installation ports.ID, actor ports.Principal,
	observation ports.GitHubHeadObservation, ids ports.IDSource, admit AdmitGitHubWork,
	retry func(context.Context, *tenantTx) error, builds bool) (ports.GitHubLookupResult, error) {
	ref, commit := observation.Revision.Ref, observation.Revision.Commit
	if ids == nil || admit == nil || observation.Fence == 0 || observation.Fence > math.MaxInt64 || !validLookupObservation(observation, commit) {
		return ports.GitHubLookupResult{}, errcode.REQ006
	}
	var result ports.GitHubLookupResult
	key := ports.GitHubLookupKey{Organization: observation.Organization, Source: observation.Revision.Source, Ref: ref}
	err := s.withGitHubLookup(ctx, installation, actor, key, func(tx *tenantTx) error {
		if _, err := tx.queries.LockOrganizationForApply(ctx, tx.org()); err != nil {
			return lookupError(err)
		}
		if builds && !observation.Failed {
			profile, err := tx.queries.BackupIsolationProfile(ctx, postgresID(installation))
			if err != nil {
				return requiredLookupError(err)
			}
			if profile == "evaluation" {
				return errcode.WithDetail(errcode.RUN002, "evaluation 프로필은 이미지 배포 전용입니다. Git 빌드에는 빌더 메모리 2 GiB 이상이 필요합니다.")
			}
		}
		var err error
		result, err = tx.recordGitHubLookup(ctx, installation, observation, ids, admit)
		if err == nil && result.Accepted && !observation.Failed && retry != nil {
			return retry(ctx, tx)
		}
		return err
	})
	if err != nil {
		return ports.GitHubLookupResult{}, err
	}
	return result, nil
}

func (s *Store) withGitHubLookup(ctx context.Context, installation ports.ID, actor ports.Principal, key ports.GitHubLookupKey,
	run func(*tenantTx) error) error {
	if s.role != API || actor.Kind() != model.SubjectSystem || key.Source == (ports.SourceConnectionRef{}) ||
		!strings.HasPrefix(string(key.Ref), "refs/heads/") || len(key.Ref) > 255 {
		return errcode.REQ006
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: installation, OrganizationID: key.Organization,
	})
	if err != nil {
		return errcode.RES001
	}
	return s.InTenantTx(ctx, scope, ports.ReadWrite, func(_ context.Context, tx ports.TenantTx) error {
		return run(tx.(*tenantTx))
	})
}

func validLookupObservation(observation ports.GitHubHeadObservation, commit string) bool {
	etag := observation.ETag
	if len(etag) > 1024 || strings.ContainsAny(etag, "\x00\r\n") {
		return false
	}
	if observation.Failed {
		return !observation.NotModified && commit == "" && etag == ""
	}
	if observation.NotModified {
		return commit == "" && etag != ""
	}
	return webhookHeadSHA.MatchString(commit) && strings.Trim(commit, "0") != ""
}

func (db *tenantTx) recordGitHubLookup(ctx context.Context, installation ports.ID, observation ports.GitHubHeadObservation,
	ids ports.IDSource, admit AdmitGitHubWork) (ports.GitHubLookupResult, error) {
	key := sqlgen.LockGitHubHeadParams{
		OrgID: db.org(), SourceID: postgresID(work.ID(observation.Revision.Source)), SourceRef: string(observation.Revision.Ref),
		InstallationID: postgresID(installation),
	}
	head, err := db.queries.LockGitHubHead(ctx, key)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ports.GitHubLookupResult{}, nil
	case err != nil:
		return ports.GitHubLookupResult{}, databaseError("could not lock GitHub lookup", err)
	case !head.Live || work.Generation(unsignedCounter(head.Fence)) != observation.Fence:
		return ports.GitHubLookupResult{}, nil
	}
	if observation.NotModified && (!head.HeadSha.Valid || observation.ETag != head.Etag) {
		return ports.GitHubLookupResult{}, errcode.RUN002
	}
	finish := sqlgen.FinishGitHubLookupParams{OrgID: key.OrgID, SourceID: key.SourceID, SourceRef: key.SourceRef}
	added := !observation.Failed && !observation.NotModified && observation.Revision.Commit != head.HeadSha.String
	if !observation.Failed && !observation.NotModified {
		finish.Etag = pgtype.Text{String: observation.ETag, Valid: true}
	}
	var obs ports.ID
	if added {
		if head.TransitionNo == math.MaxInt64 {
			return ports.GitHubLookupResult{}, errcode.PLATFORM001
		}
		finish.HeadSha = pgtype.Text{String: observation.Revision.Commit, Valid: true}
		finish.TransitionNo = pgtype.Int8{Int64: head.TransitionNo + 1, Valid: true}
		obs, err = db.insertGitHubTransition(ctx, installation, observation, ids, finish.TransitionNo.Int64)
		if err != nil {
			return ports.GitHubLookupResult{}, err
		}
	}
	next, err := db.queries.FinishGitHubLookup(ctx, finish)
	if err != nil {
		return ports.GitHubLookupResult{}, databaseError("could not finish GitHub lookup", err)
	}
	if added {
		if err := admit(ctx, db, observation, obs); err != nil {
			return ports.GitHubLookupResult{}, err
		}
	}
	return ports.GitHubLookupResult{
		Admitted: added, Accepted: true, Next: lookupFence(next.Fence, next.LookupExpiresAt, next.Etag),
	}, nil
}

func (db *tenantTx) insertGitHubTransition(ctx context.Context, installation ports.ID, observation ports.GitHubHeadObservation,
	ids ports.IDSource, transition int64) (ports.ID, error) {
	obs, err := ids.New()
	if err != nil {
		return ports.ID{}, err
	}
	count, err := db.queries.AdmitGitHubHead(ctx, sqlgen.AdmitGitHubHeadParams{
		OrgID: db.org(), SourceID: postgresID(work.ID(observation.Revision.Source)), SourceRef: string(observation.Revision.Ref),
		ObservationID: postgresID(obs), InstallationID: postgresID(installation), DeliveryID: postgresID(observation.Delivery),
		ObservedSha: observation.Revision.Commit, TransitionNo: transition,
	})
	return obs, affected("could not admit approved GitHub head", count, err)
}

func lookupFence(number int64, deadline pgtype.Timestamptz, etag string) ports.GitHubLookupFence {
	if !deadline.Valid {
		return ports.GitHubLookupFence{}
	}
	return ports.GitHubLookupFence{Number: work.Generation(unsignedCounter(number)), ExpiresAt: deadline.Time, ETag: etag}
}
