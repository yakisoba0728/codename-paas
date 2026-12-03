package postgres

import (
	"context"
	"errors"
	"math"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

const initLogOffset = `
	INSERT INTO log_spool_offsets (org_id, agent_id, spool_epoch, next_offset)
	VALUES ($1, $2, $3, 0) ON CONFLICT DO NOTHING`

// CommitLogPage advances the cursor in the same transaction as the page.
// A fully committed prefix can be acknowledged again after losing its ACK.
func (store *Store) CommitLogPage(ctx context.Context, page ports.LogPage) error {
	if !validLogPage(page) {
		return errcode.REQ006
	}
	return store.inWorkerTx(ctx, page.Organization, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if err := q.ShareTrustLock(ctx, postgresID(store.installation)); err != nil {
			return databaseError("could not lock log trust", err)
		}
		var generation int64
		err := tx.QueryRow(ctx, `SELECT i.trust_generation::bigint
			FROM installations i JOIN organizations o ON o.installation_id = i.id
			WHERE i.id = $1 AND o.id = $2
				AND NOT (i.restore_locked OR i.upgrade_failed_locked
					OR i.issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')`,
			postgresID(store.installation), postgresID(page.Organization)).Scan(&generation)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && generation != signedStepGeneration(uint64(page.TrustGeneration))) {
			return errcode.AGENT003
		}
		if err != nil {
			return databaseError("could not read log trust", err)
		}
		return commitLogPage(ctx, tx, page)
	})
}

func commitLogPage(ctx context.Context, tx pgx.Tx, page ports.LogPage) error {
	org, agent, epoch := postgresID(page.Organization), postgresID(page.Agent), postgresID(page.Epoch)
	if _, err := tx.Exec(ctx, initLogOffset, org, agent, epoch); err != nil {
		return databaseError("could not initialize spool offset", err)
	}
	var current int64
	err := tx.QueryRow(ctx, `SELECT next_offset FROM log_spool_offsets
		WHERE org_id = $1 AND agent_id = $2 AND spool_epoch = $3 FOR UPDATE`, org, agent, epoch).Scan(&current)
	if err != nil {
		return databaseError("could not lock spool offset", err)
	}
	if page.End <= current {
		return nil
	}
	if page.Start > current {
		return errcode.REQ006
	}
	if len(page.Entries) == 0 {
		_, err = tx.Exec(ctx, `INSERT INTO log_gaps
			(org_id, agent_id, spool_epoch, start_offset, end_offset, reason, observed_at)
			VALUES ($1, $2, $3, $4, $5, $6, now())`, org, agent, epoch, current, page.End, page.GapReason)
	} else {
		err = insertLogLines(ctx, tx, page, current)
	}
	if err != nil {
		return databaseError("could not insert verified log page", err)
	}
	_, err = tx.Exec(ctx, `UPDATE log_spool_offsets SET next_offset = $4, updated_at = now()
		WHERE org_id = $1 AND agent_id = $2 AND spool_epoch = $3`, org, agent, epoch, page.End)
	return databaseError("could not advance spool offset", err)
}

func insertLogLines(ctx context.Context, tx pgx.Tx, page ports.LogPage, current int64) error {
	const insert = `INSERT INTO logs
		(org_id, agent_id, spool_epoch, spool_offset, application_id, service_id, operation_id,
		 project_id, environment_id, stream_type, observed_at, safe_text)
		SELECT org_id, $2, $3, $4, id, $6, $7, project_id, environment_id, $8, $9, $10
		FROM applications WHERE org_id = $1 AND id = $5
		AND ($7::uuid IS NULL OR EXISTS (
			SELECT FROM operations WHERE operations.org_id = applications.org_id
			AND operations.id = $7 AND operations.project_id = applications.project_id
			AND operations.environment_id = applications.environment_id))`
	var statements pgx.Batch
	for i, line := range page.Entries {
		offset := page.Start + int64(i)
		if offset >= current {
			statements.Queue(insert, postgresID(page.Organization), postgresID(page.Agent), postgresID(page.Epoch), offset,
				postgresID(line.Application), postgresID(line.Service), postgresID(line.Operation), line.Kind, line.ObservedAt, line.SafeText)
		}
	}
	results := tx.SendBatch(ctx, &statements)
	var err error
	for range statements.Len() {
		tag, execErr := results.Exec()
		if execErr != nil {
			err = execErr
			break
		}
		if tag.RowsAffected() != 1 {
			err = ErrNotFound
			break
		}
	}
	return errors.Join(err, results.Close())
}

func validLogPage(page ports.LogPage) bool {
	if page.Organization == (ports.ID{}) || page.Agent == (ports.ID{}) || page.Epoch == (ports.ID{}) ||
		page.TrustGeneration == 0 || page.TrustGeneration > math.MaxInt64 || page.Start < 0 || page.End <= page.Start {
		return false
	}
	if len(page.Entries) == 0 {
		switch page.GapReason {
		case "spool-limit", "retention", "storage-failure":
			return true
		default:
			return false
		}
	}
	if len(page.Entries) > ports.MaxLogPageEntries || int64(len(page.Entries)) != page.End-page.Start || page.GapReason != "" {
		return false
	}
	for _, line := range page.Entries {
		if line.Application == (ports.ID{}) || line.ObservedAt.IsZero() || len(line.SafeText) > ports.MaxLogTextBytes ||
			strings.ContainsRune(line.SafeText, 0) || (line.Kind != "build" && line.Kind != "runtime") {
			return false
		}
	}
	return true
}
