package postgres

import (
	"context"
	"errors"
	"strconv"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type GitHubIngressVerifier func(context.Context, ports.GitHubVerification) (bool, error)

func (s *Store) ReceiveGitHub(ctx context.Context, install ports.ID, delivery ports.GitHubDelivery, verify GitHubIngressVerifier) (bool, error) {
	if s.role != API || install == (ports.ID{}) || delivery.HookID == (ports.ID{}) ||
		delivery.DeliveryID == (ports.ID{}) || len(delivery.Body) == 0 || len(delivery.Body) > 1<<20 || verify == nil {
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
		if err := verifyGitHubIngress(ctx, q, install, row, delivery, verify); err != nil {
			return err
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

func verifyGitHubIngress(ctx context.Context, q *sqlgen.Queries, install ports.ID, row sqlgen.ReadGitHubHookRow,
	delivery ports.GitHubDelivery, verify GitHubIngressVerifier) error {
	bound, err := q.ConfirmWebhookOrganization(ctx, sqlgen.ConfirmWebhookOrganizationParams{ID: row.OrgID, InstallationID: postgresID(install)})
	if err != nil {
		return databaseError("could not validate webhook installation", err)
	}
	if !bound {
		return errcode.RES001
	}
	secret, err := q.ReadGitHubWebhookSecret(ctx, sqlgen.ReadGitHubWebhookSecretParams{OrgID: row.OrgID, ID: row.SourceID})
	if err != nil {
		return lookupError(err)
	}
	if !secret.Valid {
		return errcode.RES001
	}
	valid, err := verify(ctx, ports.GitHubVerification{Organization: row.OrgID.Bytes, Secret: secret.Bytes, Delivery: delivery})
	if err != nil {
		return err
	}
	if !valid {
		return errcode.AUTH002
	}
	return nil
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
