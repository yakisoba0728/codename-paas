package postgres

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (s *Store) ReceiveGitHub(ctx context.Context, install ports.ID, delivery ports.GitHubDelivery) (bool, error) {
	if s.role != API || install == (ports.ID{}) || delivery.HookID == (ports.ID{}) ||
		delivery.DeliveryID == (ports.ID{}) || len(delivery.Body) == 0 || len(delivery.Body) > 1<<20 {
		return false, errcode.REQ001
	}
	var added bool
	err := s.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		hook := postgresID(delivery.HookID)
		if err := q.BindObjectIndex(ctx, hook); err != nil {
			return databaseError("could not bind GitHub hook lookup", err)
		}
		row, err := q.ReadGitHubHook(ctx, hook)
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.RES001
		}
		if err != nil {
			return databaseError("could not locate GitHub hook", err)
		}
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: row.OrgID, SubjectID: hook}); err != nil {
			return databaseError("could not bind GitHub hook organization", err)
		}
		bound, err := q.ConfirmWebhookOrganization(ctx, sqlgen.ConfirmWebhookOrganizationParams{
			ID: row.OrgID, InstallationID: postgresID(install),
		})
		if err != nil {
			return databaseError("could not validate webhook installation", err)
		}
		if !bound {
			return errcode.RES001
		}
		count, err := q.InsertGitHubDelivery(ctx, sqlgen.InsertGitHubDeliveryParams{
			OrgID: row.OrgID, InstallationID: postgresID(install), SourceID: row.SourceID,
			DeliveryID: postgresID(delivery.DeliveryID), EventType: delivery.Event, RawBody: delivery.Body, SignatureHeader: delivery.Signature,
		})
		if err != nil || count == 0 {
			return databaseError("could not accept GitHub delivery", err)
		}
		added = true
		if err := q.BindTenantInstallation(ctx, row.OrgID); err != nil {
			return databaseError("could not bind GitHub dispatch installation", err)
		}
		return databaseError("could not schedule GitHub processing", q.ScheduleDispatchOrg(ctx, row.OrgID))
	})
	return added, err
}

type VerifyGitHubDelivery func(context.Context, ports.QueuedGitHubDelivery, func(context.Context) (bool, error)) (bool, error)

func (s *Store) ProcessGitHubDelivery(ctx context.Context, org ports.ID, verify VerifyGitHubDelivery) (bool, error) {
	if verify == nil || s.role != Worker {
		return false, ErrTenantScope
	}
	var found bool
	err := s.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.LockGitHubDelivery(ctx, postgresID(org))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not lock a pending GitHub delivery", err)
		}
		found = true
		defer clear(row.RawBody)
		return processGitHubRow(ctx, q, org, row, verify)
	})
	return found, err
}

func processGitHubRow(ctx context.Context, queries *sqlgen.Queries, org ports.ID,
	row sqlgen.LockGitHubDeliveryRow, verify VerifyGitHubDelivery) error {
	if err := queries.LockGitHubSource(ctx, org.String()+"/"+ports.ID(row.SourceID.Bytes).String()); err != nil {
		return databaseError("could not lock GitHub delivery identity", err)
	}
	repository, repoErr := strconv.ParseInt(row.RepositoryID, 10, 64)
	installation, installErr := strconv.ParseInt(row.GithubInstallationID, 10, 64)
	if repoErr != nil || installErr != nil {
		return errcode.PLATFORM001
	}
	input := ports.QueuedGitHubDelivery{
		ID: row.ID.Bytes, Organization: org, Source: row.SourceID.Bytes, Secret: row.WebhookSecretVersionID.Bytes,
		Repository: repository, Installation: installation, Branch: row.ApprovedBranch, ReceivedAt: row.ReceivedAt.Time,
		Delivery: ports.GitHubDelivery{DeliveryID: row.DeliveryID.Bytes, Event: row.EventType, Signature: row.SignatureHeader, Body: row.RawBody},
	}
	duplicate := func(ctx context.Context) (bool, error) {
		return queries.FindVerifiedGitHubDuplicate(ctx, sqlgen.FindVerifiedGitHubDuplicateParams{
			OrgID: postgresID(org), SourceID: row.SourceID, DeliveryID: row.DeliveryID, Digest: row.WBodyDigest,
		})
	}
	valid, err := verify(ctx, input, duplicate)
	if err != nil {
		return err
	}
	count, err := queries.SetGitHubDeliveryProcessed(ctx, sqlgen.SetGitHubDeliveryProcessedParams{
		OrgID: postgresID(org), ID: row.ID, Verified: valid,
	})
	return affected("could not process GitHub delivery", count, err)
}

func (s *Store) ProcessGitHubBatches(ctx context.Context, verify VerifyGitHubDelivery) error {
	if s.role != Worker || s.installation == (ports.ID{}) || verify == nil {
		return ErrTenantScope
	}
	var after ports.ID
	var retry error
	for ctx.Err() == nil {
		orgs, err := s.webhookOrganizations(ctx, after)
		if err != nil || len(orgs) == 0 {
			return errors.Join(err, retry)
		}
		for _, org := range orgs {
			for range 8 {
				found, err := s.ProcessGitHubDelivery(ctx, org.Bytes, verify)
				if err != nil || !found {
					retry = errors.Join(retry, err)
					break
				}
			}
			after = org.Bytes
		}
	}
	return ctx.Err()
}

func (s *Store) RetainGitHubDeliveries(ctx context.Context) error {
	if s.role != Worker || s.installation == (ports.ID{}) {
		return ErrTenantScope
	}
	var after ports.ID
	for {
		orgs, err := s.webhookOrganizations(ctx, after)
		if err != nil || len(orgs) == 0 {
			return err
		}
		for _, org := range orgs {
			for count := int64(100); count == 100; {
				err := s.inWorkerTx(ctx, org.Bytes, func(_ pgx.Tx, q *sqlgen.Queries) error {
					var err error
					count, err = q.DeleteOldGitHubDeliveries(ctx, org)
					return err
				})
				if err != nil {
					return err
				}
			}
			after = org.Bytes
		}
	}
}

func (s *Store) webhookOrganizations(ctx context.Context, after ports.ID) ([]pgtype.UUID, error) {
	var orgs []pgtype.UUID
	err := s.inTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		id := postgresID(s.installation)
		if err := q.BindInstallation(ctx, id); err != nil {
			return err
		}
		var err error
		orgs, err = q.ListWebhookOrganizations(ctx, sqlgen.ListWebhookOrganizationsParams{InstallationID: id, AfterID: postgresID(after)})
		return err
	})
	return orgs, err
}

var webhookHeadSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

type AdmitGitHubWork func(context.Context, ports.TenantTx, ports.GitHubHeadObservation, ports.ID) error

func (s *Store) AdmitGitHubHead(ctx context.Context, installation ports.ID, actor ports.Principal,
	observation ports.GitHubHeadObservation, ids ports.IDSource, admit AdmitGitHubWork) (bool, error) {
	revision := observation.Revision
	if s.role != API || ids == nil || admit == nil || actor.Kind() != model.SubjectSystem ||
		!webhookHeadSHA.MatchString(revision.Commit) || strings.Trim(revision.Commit, "0") == "" ||
		revision.Source == (ports.SourceConnectionRef{}) || observation.LookupStartedAt.IsZero() {
		return false, errcode.REQ006
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: installation, OrganizationID: observation.Organization,
	})
	if err != nil {
		return false, errcode.RES001
	}
	var added bool
	err = s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		var obs ports.ID
		var err error
		obs, err = recordGitHubObservation(ctx, tx.(*tenantTx).queries, installation, observation, ids)
		if err != nil || obs == (ports.ID{}) {
			return err
		}
		added = true
		return admit(ctx, tx, observation, obs)
	})
	return added && err == nil, err
}

func recordGitHubObservation(ctx context.Context, q *sqlgen.Queries, installation ports.ID,
	observation ports.GitHubHeadObservation, ids ports.IDSource) (ports.ID, error) {
	revision := observation.Revision
	started := observation.LookupStartedAt.UTC().Truncate(time.Microsecond)
	key := sqlgen.LockGitHubHeadParams{
		OrgID: postgresID(observation.Organization), SourceID: postgresID(ports.ID(revision.Source)), SourceRef: string(revision.Ref),
	}
	previous, err := q.LockGitHubHead(ctx, key)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ports.ID{}, databaseError("could not lock GitHub head", err)
	}
	if obsoleteGitHubLookup(started, previous.LookupStartedAt) {
		return ports.ID{}, nil
	}
	params := sqlgen.SaveGitHubHeadParams{
		OrgID: key.OrgID, SourceID: key.SourceID, SourceRef: key.SourceRef, InstallationID: postgresID(installation),
		HeadSha: revision.Commit, TransitionNo: previous.TransitionNo, LookupStartedAt: timestamp(started),
	}
	if previous.HeadSha == revision.Commit {
		_, err := q.SaveGitHubHead(ctx, params)
		return ports.ID{}, databaseError("could not refresh GitHub head", err)
	}
	if params.TransitionNo == math.MaxInt64 {
		return ports.ID{}, errcode.PLATFORM001
	}
	params.TransitionNo++
	return insertGitHubTransition(ctx, q, params, observation.Delivery, ids)
}

func obsoleteGitHubLookup(started time.Time, previous pgtype.Timestamptz) bool {
	return previous.Valid && !started.After(previous.Time)
}

func insertGitHubTransition(ctx context.Context, q *sqlgen.Queries, head sqlgen.SaveGitHubHeadParams,
	delivery ports.ID, ids ports.IDSource) (ports.ID, error) {
	obs, err := ids.New()
	if err != nil {
		return ports.ID{}, err
	}
	count, err := q.AdmitGitHubHead(ctx, sqlgen.AdmitGitHubHeadParams{
		OrgID: head.OrgID, SourceID: head.SourceID, SourceRef: head.SourceRef, ObservationID: postgresID(obs),
		InstallationID: head.InstallationID, DeliveryID: postgresID(delivery), ObservedSha: head.HeadSha, TransitionNo: head.TransitionNo,
	})
	if err != nil || count == 0 {
		return ports.ID{}, databaseError("could not admit approved GitHub head", err)
	}
	count, err = q.SaveGitHubHead(ctx, head)
	return obs, affected("could not record GitHub head", count, err)
}
