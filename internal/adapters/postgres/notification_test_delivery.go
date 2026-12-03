package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type NotificationTestDelivery struct {
	Channel    ports.ID
	At         time.Time
	Endpoint   string
	Credential ports.SecretVersionRef
}

func (store *Store) NotificationTestStep(ctx context.Context, key ports.StepKey) (ports.Digest, bool, error) {
	var digest ports.Digest
	var found bool
	err := store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := loadNotificationTest(ctx, q, key)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not locate notification test operation", err)
		}
		found = true
		if row.FinishedAt.Valid || row.Phase == sqlgen.OperationPhaseHeld {
			return ErrAlreadyDone
		}
		if len(row.OPlanDigest) != len(digest) {
			return errcode.PLATFORM001
		}
		digest = ports.Digest(row.OPlanDigest)
		return nil
	})
	return digest, found, err
}

func loadNotificationTest(ctx context.Context, q *sqlgen.Queries, key ports.StepKey) (sqlgen.LoadNotificationTestRow, error) {
	return q.LoadNotificationTest(ctx, sqlgen.LoadNotificationTestParams{
		OrgID: postgresID(key.OrganizationID), ID: postgresID(ports.ID(key.OperationID)),
	})
}

// BeginNotificationTest makes a durable one-shot claim under the approved
// step fence. A retry finding a pending claim never sends a second request.
func (store *Store) BeginNotificationTest(ctx context.Context, lease ports.LeaseFence) (NotificationTestDelivery, bool, error) {
	var delivery NotificationTestDelivery
	var found bool
	err := store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		key := lease.Key
		step, err := store.lockStep(ctx, q, key)
		if err != nil {
			return err
		}
		if !sameLease(step, lease) {
			return ErrFenceLost
		}
		row, err := loadNotificationTest(ctx, q, key)
		if err != nil {
			return errorsOrNotFoundCode(err, "could not read notification test operation")
		}
		active, err := notificationTestPrincipal(ctx, q, key, row)
		if err != nil {
			return err
		}
		switch {
		case !active:
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "principal-revoked")
		case !row.PolicyCurrent || row.CurrentGeneration != row.PBaseGeneration ||
			(row.CredentialVersionID.Valid && !row.SecretID.Valid):
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "policy-changed")
		}
		count, err := q.BeginNotificationTestDelivery(ctx, sqlgen.BeginNotificationTestDeliveryParams{
			OrgID: postgresID(key.OrganizationID), ChannelID: row.SubjectID, TestOperationID: postgresID(ports.ID(key.OperationID)),
		})
		if err != nil {
			return databaseError("could not claim notification test", err)
		}
		if count == 0 {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "result-unknown")
		}
		delivery = NotificationTestDelivery{Channel: row.SubjectID.Bytes, Endpoint: row.Endpoint, At: row.CreatedAt.Time}
		if row.CredentialVersionID.Valid {
			delivery.Credential = ports.SecretVersionRef{
				SecretID: row.SecretID.Bytes, VersionID: row.CredentialVersionID.Bytes, Purpose: "notification",
			}
		}
		found = true
		return nil
	})
	return delivery, found, err
}

func notificationTestPrincipal(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, row sqlgen.LoadNotificationTestRow) (bool, error) {
	if !row.PrincipalValid {
		return false, nil
	}
	if err := q.BindIdentitySubject(ctx, row.PrincipalUserID); err != nil {
		return false, databaseError("could not bind the test notification principal", err)
	}
	active, err := q.NotificationTestPrincipalActive(ctx, sqlgen.NotificationTestPrincipalActiveParams{
		ID: row.PrincipalUserID, OrgID: postgresID(key.OrganizationID), TokenID: row.PrincipalTokenID,
	})
	return active, databaseError("could not verify test notification principal", err)
}

func (store *Store) FinishNotificationTest(ctx context.Context, lease ports.LeaseFence, outcome runtime.Outcome) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		receipt := ports.StepReceipt{WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: outcome}}
		if err := store.completeLocalStep(ctx, q, lease, receipt); err != nil {
			return err
		}
		if outcome == runtime.OutcomeUnknown {
			return nil
		}
		status := "failed"
		if outcome == runtime.OutcomeObserved {
			status = "delivered"
		}
		key := lease.Key
		if err := requireWrite(q.FinishNotificationTestDelivery(ctx, sqlgen.FinishNotificationTestDeliveryParams{
			OrgID: postgresID(key.OrganizationID), OperationID: postgresID(ports.ID(key.OperationID)), Outcome: status,
		})); err != nil {
			return err
		}
		if outcome == runtime.OutcomeObserved {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseSucceeded, "")
		}
		return nil
	})
}
