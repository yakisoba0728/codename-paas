package postgres

import (
	"context"
	"errors"
	"log/slog"
	"math"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func (store *Store) InsertReceipt(ctx context.Context, org ports.ID, frame []byte) error {
	if store.role != Gateway || org == (ports.ID{}) || len(frame) == 0 || len(frame) > 262144 {
		return ErrTenantScope
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: postgresID(org)}); err != nil {
			return databaseError("could not bind receipt organization", err)
		}
		return databaseError("could not insert receipt frame", q.InsertReceiptFrame(ctx, sqlgen.InsertReceiptFrameParams{
			OrgID: postgresID(org), Frame: frame,
		}))
	})
}

func (store *Store) WithReceipt(ctx context.Context, scope ports.TenantScope, process func(context.Context, ports.TenantTx, []byte) error) (bool, error) {
	if process == nil {
		return false, ErrTxCallback
	}
	if store.QueuePool() == nil || scope.Ref().InstallationID != store.installation {
		return false, ErrTenantScope
	}
	org := scope.Ref().OrganizationID
	var processed bool
	var duplicate runtime.InventoryRejection
	err := store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, scoped ports.TenantTx) error {
		// InTenantTx already bound scope.Ref().InstallationID, which equals store.installation here.
		tx := scoped.(*tenantTx)
		q := tx.queries
		row, err := q.LockReceiptFrame(ctx, postgresID(org))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError("could not lock receipt frame", err)
		}
		processErr := tx.processInboxFrame(ctx, row.Frame, process)
		duplicate, err = finishInboxFrame(ctx, q, org, row.ID, processErr)
		processed = err == nil
		return err
	})
	if err == nil && duplicate.Reason != 0 {
		slog.WarnContext(ctx, "Kubernetes inventory rejection audit deduplicated",
			"organization_id", org.String(), "agent_id", duplicate.Agent.String(), "reason", duplicate.Reason.String(), "count", 1)
	}
	return processed && err == nil, err
}

// PruneReceiptInbox removes one batch of expired raw frames in a separate organization transaction.
func (store *Store) PruneReceiptInbox(ctx context.Context, org ports.ID) (int64, error) {
	var removed int64
	err := store.inWorkerTx(ctx, org, func(_ pgx.Tx, q *sqlgen.Queries) error {
		var err error
		removed, err = q.DeleteExpiredReceiptFrames(ctx, postgresID(org))
		return databaseError("could not prune receipt inbox", err)
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// The savepoint rolls back a rejected frame's writes and clears any failed
// statement before the outer transaction records its denial and retires it.
func (tx *tenantTx) processInboxFrame(ctx context.Context, frame []byte, process func(context.Context, ports.TenantTx, []byte) error) error {
	savepoint, err := tx.raw.Begin(ctx)
	if err != nil {
		return databaseError("could not begin receipt savepoint", err)
	}
	scoped := *tx
	scoped.raw, scoped.queries = savepoint, tx.queries.WithTx(savepoint)
	processErr := process(ctx, &scoped, frame)
	if processErr == nil {
		processErr = scoped.recheckRenewalReceipt(ctx)
	}
	if processErr == nil {
		return databaseError("could not release receipt savepoint", savepoint.Commit(ctx))
	}
	if err := savepoint.Rollback(ctx); err != nil {
		return databaseError("could not roll back receipt savepoint", err)
	}
	return processErr
}

func finishInboxFrame(ctx context.Context, q *sqlgen.Queries, org ports.ID, inbox pgtype.UUID, processErr error) (runtime.InventoryRejection, error) {
	var duplicate runtime.InventoryRejection
	if processErr != nil {
		var err error
		duplicate, err = auditRejectedInboxFrame(ctx, q, org, inbox, processErr)
		if err != nil {
			return duplicate, err
		}
	}
	count, err := q.MarkReceiptProcessed(ctx, sqlgen.MarkReceiptProcessedParams{OrgID: postgresID(org), InboxID: inbox})
	if err != nil {
		return duplicate, databaseError("could not mark receipt processed", err)
	}
	if count != 1 {
		return duplicate, ErrNotFound
	}
	return duplicate, nil
}

func invalidReceiptData(err error) bool {
	var postgresErr *pgconn.PgError
	if !errors.As(err, &postgresErr) {
		return false
	}
	switch postgresErr.Code {
	case "22001", "22003", "22021", "22P02", "23514":
		return true
	default:
		return false
	}
}

func auditRejectedInboxFrame(ctx context.Context, q *sqlgen.Queries, org ports.ID, inbox pgtype.UUID, processErr error) (runtime.InventoryRejection, error) {
	var inventory runtime.InventoryRejection
	if errors.As(processErr, &inventory) {
		source := "worker"
		if inventory.Gateway {
			source = "gateway"
		}
		count, err := q.AuditRejectedInventory(ctx, sqlgen.AuditRejectedInventoryParams{
			OrgID: postgresID(org), InboxID: inbox, AgentID: postgresID(inventory.Agent), Reason: inventory.Reason.String(),
			Source: source, Suppressed: int64(inventory.Suppressed),
		})
		if err == nil && count == 0 {
			return inventory, nil
		}
		return runtime.InventoryRejection{}, databaseError("could not audit rejected inventory", err)
	}
	if !errors.Is(processErr, errcode.AGENT003) {
		return runtime.InventoryRejection{}, processErr
	}
	return runtime.InventoryRejection{}, databaseError("could not audit rejected receipt", q.AuditRejectedReceipt(ctx, sqlgen.AuditRejectedReceiptParams{
		OrgID: postgresID(org), InboxID: inbox,
	}))
}

// RecordNodeReceipt consumes evidence returned by the worker verifier and checks it
// against the live operation, assigned signed intent, and session in the same transaction.
func (tx *tenantTx) RecordNodeReceipt(ctx context.Context, fence ports.LeaseFence, receipt ports.StepReceipt,
	report ports.VerifiedReport, targetID ports.ID, phase string, envelopeSequence, counter uint64, keyID string, signingBytes, signature []byte) error {
	key := fence.Key
	org := tx.session.Scope().Ref().OrganizationID
	if org != key.OrganizationID || report.Session.TrustGeneration != key.TrustGeneration ||
		report.Session.EnrollmentGeneration == 0 || report.Session.EnrollmentGeneration > math.MaxInt64 ||
		report.Sequence == 0 || targetID == (ports.ID{}) || envelopeSequence == 0 || envelopeSequence > math.MaxInt64 || counter == 0 || counter > math.MaxInt64 || report.Digest == (ports.Digest{}) ||
		receipt.WorkDigest != fence.WorkDigest || receipt.Result.Resource.Generation > math.MaxInt64 ||
		receipt.Result.Resource.Fence > math.MaxInt64 || len(signature) != 64 ||
		len(signingBytes) == 0 || len(signingBytes) > 262144 || keyID == "" ||
		!receiptMatchesOutcome(phase, receipt.Result.Outcome) {
		return errcode.AGENT003
	}
	release, rolloutErr := tx.lockRolloutReceipt(ctx, key)
	if rolloutErr != nil {
		return rolloutErr
	}
	step, cancelling, reportOnly, err := tx.store.lockStepMode(ctx, tx.queries, key, true, true)
	if err != nil && !errors.Is(err, ErrAlreadyDone) && !errors.Is(err, errcode.WORK002) && !errors.Is(err, errcode.WORK003) {
		return err
	}
	committed, lookupErr := tx.queries.FindCommittedReceipt(ctx, sqlgen.FindCommittedReceiptParams{
		OrgID: postgresID(org), OperationID: postgresID(ports.ID(key.OperationID)),
		StepNo: signedStepNumber(uint32(key.Step)), EnvelopeSequence: int64(envelopeSequence), Phase: phase,
	})
	switch {
	case lookupErr == nil:
		if ports.Digest(committed) == report.Digest {
			return nil
		}
		return errcode.AGENT003
	case !errors.Is(lookupErr, pgx.ErrNoRows):
		return databaseError("could not check committed receipt", lookupErr)
	case err != nil:
		return errcode.AGENT003
	}
	if !step.AgentID.Valid || step.AgentID.Bytes != report.Session.AgentID || step.TargetID != postgresID(targetID) {
		return errcode.AGENT003
	}
	fence, err = tx.receiptLease(ctx, step, fence, phase, cancelling || reportOnly)
	if err != nil {
		return err
	}
	count, err := tx.queries.RecordVerifiedReceipt(ctx, sqlgen.RecordVerifiedReceiptParams{
		OrgID: postgresID(org), OperationID: postgresID(ports.ID(key.OperationID)), StepNo: signedStepNumber(uint32(key.Step)),
		Attempt: signedStepNumber(fence.Attempt), Fence: signedStepGeneration(uint64(fence.Token)), Digest: fence.WorkDigest[:],
		TrustGeneration: signedStepGeneration(uint64(key.TrustGeneration)), AgentID: step.AgentID,
		EnrollmentGeneration: int64(report.Session.EnrollmentGeneration), SessionID: postgresID(report.Session.SessionID),
		TargetID: postgresID(targetID), EnvelopeSequence: int64(envelopeSequence),
		ResourceID: postgresID(receipt.Result.Resource.ID), ResourceFence: int64(receipt.Result.Resource.Fence),
		Phase: phase, ObservedGeneration: observedReceiptGeneration(receipt.Result),
		ResultCode:    nodeReceiptCode(receipt.Result.Code),
		ReportCounter: int64(counter), ContentDigest: report.Digest[:], SigningBytes: signingBytes, KeyID: keyID, Signature: signature,
	})
	if invalidReceiptData(err) {
		return errcode.AGENT003
	}
	if err != nil {
		return databaseError("could not persist verified receipt", err)
	}
	if count == 0 {
		return errcode.AGENT003
	}
	if phase == "Accepted" || !step.LeaseLive || reportOnly {
		return nil
	}
	if !cancelling && release != nil {
		return release.finish(ctx, tx, fence, receipt, targetID, report.Session.AgentID)
	}
	return tx.finishNodeReceipt(ctx, key, fence, receipt, cancelling)
}

// A report binds the lease token and attempt. The holder and renewable
// expiration are database state and are not part of the node's report.
func (tx *tenantTx) receiptLease(ctx context.Context, step sqlgen.LockStepRow, fence ports.LeaseFence, phase string,
	reportOnly bool) (ports.LeaseFence, error) {
	fence.Key.HolderID, fence.ExpiresAt = step.LeaseHolder.Bytes, step.LeaseExpiresAt.Time
	switch {
	case reportOnly:
		// Preserve the signed report without allowing updates during a trust hold.
		step.LeaseLive = step.LeaseHolder.Valid && step.LeaseExpiresAt.Valid
	case !step.LeaseLive && (phase == "Completed" || phase == "Rejected"):
		// A builder can report a terminal result after losing the lease. The
		// verified receipt still has to match the current attempt and fences.
		action, err := tx.builderReceiptAction(ctx, fence.Key, fence.Attempt)
		if err != nil {
			return fence, err
		}
		step.LeaseLive = action != ""
	}
	if !sameLease(step, fence) {
		return fence, errcode.AGENT003
	}
	return fence, nil
}

func observedReceiptGeneration(receipt runtime.Receipt) int64 {
	if receipt.Outcome == runtime.OutcomeObserved {
		return signedStepGeneration(uint64(receipt.Resource.Generation))
	}
	return 0
}

func nodeReceiptCode(code string) pgtype.Text {
	if code == "execution-not-authorized" {
		code = string(errcode.AGENT003)
	}
	return pgtype.Text{String: code, Valid: code != ""}
}

func (tx *tenantTx) finishNodeReceipt(ctx context.Context, key ports.StepKey, fence ports.LeaseFence, receipt ports.StepReceipt, cancelling bool) error {
	if _, delivery, pull := work.DockerPullStep(key.Step); pull && delivery && !cancelling {
		return clearStepLease(ctx, tx.queries, fence, receipt.Result.Outcome != runtime.OutcomeUnknown)
	}
	if !cancelling && key.Step > 1 {
		buildWork, err := tx.finishBuildReceipt(ctx, key, fence, receipt)
		if err != nil || buildWork {
			return err
		}
		pathWork, err := tx.finishRoutePathReceipt(ctx, fence, receipt)
		if err != nil || pathWork {
			return err
		}
	}
	if err := finishStep(ctx, tx.queries, fence, receipt, cancelling); err != nil {
		return err
	}
	if cancelling {
		return nil
	}
	return tx.finishEdgeReceipt(ctx, key, receipt.Result)
}

func receiptMatchesOutcome(phase string, outcome runtime.Outcome) bool {
	switch phase {
	case "Accepted":
		return outcome == 0
	case "Completed":
		return outcome == runtime.OutcomeObserved
	case "Rejected":
		return outcome == runtime.OutcomeRejected
	case "ResultUnknown":
		return outcome == runtime.OutcomeUnknown
	default:
		return false
	}
}
