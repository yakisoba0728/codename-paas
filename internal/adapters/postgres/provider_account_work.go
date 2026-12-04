package postgres

import (
	"context"
	"crypto/sha256"
	"errors"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type ProviderAccountWork struct {
	Account              ports.ProviderAccountRef
	Provider, ExternalID string
	Zones, Tags          []string
	Credential           ports.SecretVersionRef
	Payload              ports.StorageCiphertext
	Outcome              ports.ProviderAccountOutcome
}

func providerAccountParams(key ports.StepKey) sqlgen.ReadProviderAccountWorkParams {
	return sqlgen.ReadProviderAccountWorkParams{OrgID: postgresID(key.OrganizationID),
		OperationID: postgresID(ports.ID(key.OperationID)), TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration))}
}

func providerAccountDigest(row sqlgen.ReadProviderAccountWorkRow) ports.Digest {
	hash := sha256.New()
	_, _ = hash.Write([]byte("codename/provider-account-verification/v1"))
	_, _ = hash.Write(row.OPlanDigest)
	_, _ = hash.Write(row.CredentialVersionID.Bytes[:])
	return ports.Digest(hash.Sum(nil))
}

func (store *Store) ProviderAccountStep(ctx context.Context, key ports.StepKey) (digest ports.Digest, found, terminal bool, err error) {
	err = store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := q.ReadProviderAccountWork(ctx, providerAccountParams(key))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not load account verification step", err)
		}
		if key.Step != 1 {
			return errcode.WORK003
		}
		found, terminal = true, row.FinishedAt.Valid || row.Phase == sqlgen.OperationPhaseHeld
		digest = providerAccountDigest(row)
		return nil
	})
	return digest, found, terminal, err
}

func (store *Store) BeginProviderAccountVerification(ctx context.Context, lease ports.LeaseFence) (work ProviderAccountWork, ready bool, err error) {
	key := lease.Key
	err = store.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.fencedProviderAccount(ctx, q, lease)
		if err != nil {
			return err
		}
		if row.Outcome.Valid {
			work.Outcome, ready = ports.ProviderAccountOutcome(row.Outcome.String), true
			return nil
		}
		active, err := providerAccountPrincipal(ctx, q, key, row)
		if err != nil {
			return err
		}
		if !active {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "principal-revoked")
		}
		if !row.Current {
			return settleStep(ctx, q, key, sqlgen.OperationPhaseHeld, "policy-changed")
		}
		work, err = readProviderAccountCredential(ctx, q, key, row)
		if err != nil {
			return err
		}
		ready = true
		_, err = markProviderAttempt(ctx, q, key)
		return err
	})
	return work, ready, err
}

func readProviderAccountCredential(ctx context.Context, q *sqlgen.Queries, key ports.StepKey,
	row sqlgen.ReadProviderAccountWorkRow) (ProviderAccountWork, error) {
	purpose := "provider-" + row.ProviderType
	payload, err := q.ReadProviderAccountCiphertext(ctx, sqlgen.ReadProviderAccountCiphertextParams{
		OrgID: postgresID(key.OrganizationID), VersionID: row.CredentialVersionID, Purpose: purpose,
	})
	if err != nil {
		return ProviderAccountWork{}, errorsOrNotFoundCode(err, "could not read provider account credential")
	}
	return ProviderAccountWork{Account: row.AccountID.Bytes, Provider: row.ProviderType, ExternalID: row.ProviderAccountID,
		Zones: row.RequestedZoneRefs, Tags: row.RequestedTags,
		Credential: ports.SecretVersionRef{SecretID: row.SecretID.Bytes, VersionID: row.CredentialVersionID.Bytes, Purpose: ports.SecretPurpose(purpose)},
		Payload:    ports.StorageCiphertext{KeyID: payload.KeyID, Data: payload.Ciphertext}}, nil
}

func (store *Store) fencedProviderAccount(ctx context.Context, q *sqlgen.Queries, lease ports.LeaseFence) (sqlgen.ReadProviderAccountWorkRow, error) {
	step, err := store.lockStep(ctx, q, lease.Key)
	if err != nil {
		return sqlgen.ReadProviderAccountWorkRow{}, err
	}
	if !sameLease(step, lease) {
		return sqlgen.ReadProviderAccountWorkRow{}, ErrFenceLost
	}
	row, err := q.ReadProviderAccountWork(ctx, providerAccountParams(lease.Key))
	return row, databaseError("could not read fenced account verification", err)
}

// FailProviderAccountCheck settles unavailable read-only verification without marking the account as verified or rejected.
func (store *Store) FailProviderAccountCheck(ctx context.Context, lease ports.LeaseFence) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.fencedProviderAccount(ctx, q, lease)
		if err != nil {
			return err
		}
		if row.Outcome.Valid {
			return store.completeProviderAccount(ctx, q, lease, ports.ProviderAccountOutcome(row.Outcome.String))
		}
		if err := clearStepLease(ctx, q, lease, false); err != nil {
			return err
		}
		return recordEdgeExecutionStatus(ctx, q, lease.Key, model.FailureProviderUnavailable, 0)
	})
}

// CompleteProviderAccount accounts for the outcome committed by the API even if its IPC response was lost.
func (store *Store) CompleteProviderAccount(ctx context.Context, lease ports.LeaseFence) error {
	return store.inWorkerTx(ctx, lease.Key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
		row, err := store.fencedProviderAccount(ctx, q, lease)
		if err != nil {
			return err
		}
		return store.completeProviderAccount(ctx, q, lease, ports.ProviderAccountOutcome(row.Outcome.String))
	})
}

func (store *Store) completeProviderAccount(ctx context.Context, q *sqlgen.Queries, lease ports.LeaseFence, evidence ports.ProviderAccountOutcome) error {
	var outcome runtime.Outcome
	switch evidence {
	case ports.ProviderAccountVerified:
		outcome = runtime.OutcomeObserved
	case ports.ProviderAccountRejected:
		outcome = runtime.OutcomeRejected
	case ports.ProviderAccountUnknown:
		outcome = runtime.OutcomeUnknown
	default:
		return errcode.WORK003
	}
	if err := store.completeLocalStep(ctx, q, lease, ports.StepReceipt{
		WorkDigest: lease.WorkDigest, Result: runtime.Receipt{Outcome: outcome},
	}); err != nil || outcome != runtime.OutcomeObserved {
		return err
	}
	return settleStep(ctx, q, lease.Key, sqlgen.OperationPhaseSucceeded, "")
}

// ActivateProviderAccount is the API-side commit for the verification evidence and desired scope.
func (i ProviderIntake) ActivateProviderAccount(ctx context.Context, step ports.ApprovedStepRef, evidence ports.ProviderAccountEvidence) error {
	if i.Store == nil || i.Store.role != API || step.Key.Step != 1 {
		return errcode.PROVIDER001
	}
	scope, err := providerMaterialScope(i.Installation, step)
	if err != nil {
		return err
	}
	return i.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		return transaction.(*tenantTx).activateProviderAccount(ctx, step, evidence)
	})
}

func (tx *tenantTx) activateProviderAccount(ctx context.Context, step ports.ApprovedStepRef, evidence ports.ProviderAccountEvidence) error {
	if err := tx.lockAccountApproval(ctx, step); err != nil {
		return err
	}
	row, err := tx.queries.ReadProviderAccountWork(ctx, providerAccountParams(step.Key))
	if err != nil {
		return materialRowError(err)
	}
	scope := tx.session.scope.Ref()
	if err := checkProviderNotRevoked(ctx, tx.raw, scope.InstallationID, scope.OrganizationID, row.AccountID.Bytes); err != nil {
		return errors.Join(errcode.PROVIDER001, err)
	}
	if row.Outcome.Valid && row.Outcome.String == string(evidence.Outcome) {
		return nil
	}
	active, err := providerAccountPrincipal(ctx, tx.queries, step.Key, row)
	if err != nil {
		return err
	}
	if !active || !row.Current || row.Outcome.Valid || row.FinishedAt.Valid ||
		row.Phase == sqlgen.OperationPhaseHeld || row.Phase == sqlgen.OperationPhaseCancelling ||
		providerAccountDigest(row) != step.Fence.WorkDigest {
		return errcode.PROVIDER001
	}
	if err := tx.applyVerifiedScope(ctx, row, evidence); err != nil {
		return err
	}
	outcome := pgtype.Text{String: string(evidence.Outcome), Valid: true}
	if err := requireWrite(tx.queries.UpdateProviderAccountStatus(ctx, sqlgen.UpdateProviderAccountStatusParams{
		OrgID: tx.org(), ID: row.AccountID, Generation: row.WAccountGeneration, Outcome: outcome,
	})); err != nil {
		return err
	}
	return requireWrite(tx.queries.RecordProviderAccountOutcome(ctx, sqlgen.RecordProviderAccountOutcomeParams{
		OrgID: tx.org(), OperationID: postgresID(ports.ID(step.Key.OperationID)), Outcome: outcome,
	}))
}

func (tx *tenantTx) lockAccountApproval(ctx context.Context, step ports.ApprovedStepRef) error {
	install := postgresID(tx.session.scope.Ref().InstallationID)
	if err := tx.queries.BindInstallation(ctx, install); err != nil {
		return databaseError("could not bind account installation", err)
	}
	if err := tx.queries.ShareTrustLock(ctx, install); err != nil {
		return databaseError("could not lock account installation trust", err)
	}
	op := postgresID(ports.ID(step.Key.OperationID))
	if _, err := tx.queries.LockProviderAccountActivation(ctx, sqlgen.LockProviderAccountActivationParams{
		OrgID: tx.org(), OperationID: op,
	}); err != nil {
		return materialRowError(err)
	}
	var started pgtype.Timestamptz
	var attempt pgtype.Int4
	fence := step.Fence
	err := tx.raw.QueryRow(ctx, providerLeaseSQL, tx.org(), op, 1, postgresID(step.Key.HolderID),
		signedStepGeneration(uint64(fence.Token)), signedStepNumber(fence.Attempt), fence.ExpiresAt, fence.WorkDigest[:]).Scan(&started, &attempt)
	if err != nil {
		return materialRowError(err)
	}
	if !started.Valid || !attempt.Valid || attempt.Int32 != signedStepNumber(fence.Attempt) {
		return errcode.PROVIDER001
	}
	return nil
}

func (tx *tenantTx) applyVerifiedScope(ctx context.Context, row sqlgen.ReadProviderAccountWorkRow, evidence ports.ProviderAccountEvidence) error {
	switch evidence.Outcome {
	case ports.ProviderAccountRejected, ports.ProviderAccountUnknown:
		if len(evidence.Zones) == 0 {
			return nil
		}
	case ports.ProviderAccountVerified:
		if len(evidence.Zones) == len(row.RequestedZoneRefs) {
			if err := tx.recordProviderZones(ctx, row, evidence.Zones); err != nil {
				return err
			}
			return tx.recordProviderTags(ctx, row)
		}
	}
	return errcode.PROVIDER001
}

func (tx *tenantTx) recordProviderZones(ctx context.Context, row sqlgen.ReadProviderAccountWorkRow, zones map[string]string) error {
	for _, id := range row.RequestedZoneRefs {
		name, err := validate.DNSName(zones[id])
		if err != nil || name != zones[id] {
			return errcode.PROVIDER001
		}
		if err := tx.queries.PutVerifiedProviderZone(ctx, sqlgen.PutVerifiedProviderZoneParams{
			OrgID: tx.org(), AccountID: row.AccountID, ZoneID: id, ZoneName: name,
		}); err != nil {
			return databaseError("could not record verified provider zone", err)
		}
	}
	return nil
}

func (tx *tenantTx) recordProviderTags(ctx context.Context, row sqlgen.ReadProviderAccountWorkRow) error {
	for _, tag := range row.RequestedTags {
		if err := tx.queries.PutVerifiedProviderTag(ctx, sqlgen.PutVerifiedProviderTagParams{
			OrgID: tx.org(), AccountID: row.AccountID, Tag: tag,
		}); err != nil {
			return databaseError("could not record verified provider tag", err)
		}
	}
	return nil
}

func providerAccountPrincipal(ctx context.Context, q *sqlgen.Queries, key ports.StepKey, row sqlgen.ReadProviderAccountWorkRow) (bool, error) {
	allowed, err := providerWorkPrincipal(ctx, q, key, row.PrincipalValid, row.PrincipalUserID, row.PrincipalTokenID)
	if err != nil || !allowed || row.PrincipalTokenID.Valid {
		return allowed, err
	}
	active, err := q.ProviderAccountSessionActive(ctx, sqlgen.ProviderAccountSessionActiveParams{
		SessionID: row.PrincipalSessionID, UserID: row.PrincipalUserID, TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)),
	})
	return active, databaseError("could not verify approval session", err)
}
