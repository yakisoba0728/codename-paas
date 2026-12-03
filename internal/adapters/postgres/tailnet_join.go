package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *IdentityStore) AdmitTailnetJoin(ctx context.Context, scope ports.TenantScope, session ports.HumanSession,
	server work.ID, operation model.OperationID, evidence ports.StepUpToken, stepUp ports.StepUpAuthenticator,
) (ports.TailnetJoinAdmission, error) {
	var grant ports.TailnetJoinAdmission
	ref := scope.Ref()
	if scope.Kind() != work.ScopeOrganization || scope.Subject().Kind() != model.SubjectHuman || session.Subject != scope.Subject().ID() ||
		server == (work.ID{}) || operation == (model.OperationID{}) || stepUp == nil {
		return grant, errcode.AUTH002
	}
	err := s.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		row, err := db.queries.TailnetJoinAuthority(ctx, sqlgen.TailnetJoinAuthorityParams{
			OrgID: db.org(), InstallationID: postgresID(ref.InstallationID), ServerID: postgresID(server), OperationID: postgresID(work.ID(operation)),
		})
		if err != nil {
			return errorsOrNotFoundCode(err, "could not resolve tailnet join authority")
		}
		if !row.Authorized || model.SubjectID(row.ActorID.Bytes) != session.Subject {
			return errcode.RES001
		}
		switch {
		case row.ClaimedAt.Valid || row.AdmissionID.Valid:
			return errcode.PLAN002
		case !row.ExpiresAt.Valid:
			return errcode.RES002
		case !row.ExpiresAt.Time.After(time.Now()):
			return errcode.PLAN002
		}
		if _, err := stepUp.ConsumeInTx(ctx, tx, session, plans.TailnetJoinIntent(ref, server, operation), evidence); err != nil {
			return err
		}
		nonce, err := (id.Random{}).New()
		if err != nil {
			return err
		}
		count, err := db.queries.AdmitTailnetJoin(ctx, sqlgen.AdmitTailnetJoinParams{
			OrgID: db.org(), OperationID: postgresID(work.ID(operation)), ServerID: postgresID(server), ActorID: row.ActorID,
			AdmissionID: postgresID(nonce), ExpiresAt: timestamp(tailnetAdmissionExpiry(row.ExpiresAt.Time)),
		})
		if err != nil {
			return databaseError("could not record tailnet admission", err)
		}
		if count != 1 {
			return errcode.PLAN002
		}
		if err := s.AppendInTx(ctx, tx, ports.AuditRecord{
			SubjectID: session.Subject, RequestID: ports.RequestIDFromContext(ctx), Action: "issueTailnetJoin", OperationID: operation,
		}); err != nil {
			return err
		}
		grant = ports.TailnetJoinAdmission{Organization: ref.OrganizationID, Operation: operation, ID: nonce}
		return nil
	})
	return grant, err
}

type TailnetCiphertext struct {
	Version ports.SecretVersionRef
	Payload ports.StorageCiphertext
	Expires time.Time
}

func (store *Store) TakeTailnetJoin(ctx context.Context, grant ports.TailnetJoinAdmission) (TailnetCiphertext, error) {
	var result TailnetCiphertext
	err := store.inWorkerTx(ctx, grant.Organization, func(_ pgx.Tx, q *sqlgen.Queries) error {
		if err := q.ShareTrustLock(ctx, postgresID(store.installation)); err != nil {
			return databaseError("could not lock tailnet join trust", err)
		}
		row, err := q.TakeTailnetJoin(ctx, sqlgen.TakeTailnetJoinParams{
			OrgID: postgresID(grant.Organization), OperationID: postgresID(work.ID(grant.Operation)),
			AdmissionID: postgresID(grant.ID), InstallationID: postgresID(store.installation),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return errcode.PLAN002
		}
		if err != nil {
			return databaseError("could not claim sealed tailnet join", err)
		}
		result = TailnetCiphertext{Version: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.VersionID.Bytes, Purpose: "tailnet-join"},
			Payload: ports.StorageCiphertext{KeyID: row.KeyID, Data: row.Ciphertext}, Expires: row.ExpiresAt.Time}
		return nil
	})
	return result, err
}

func tailnetAdmissionExpiry(expires time.Time) time.Time {
	if next := time.Now().Add(30 * time.Second); next.Before(expires) {
		return next
	}
	return expires
}
