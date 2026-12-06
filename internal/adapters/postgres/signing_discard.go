package postgres

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// DiscardRouteRecord is the signer's own record of route work that bears on
// retiring a failed candidate. Every input is a signed ApplyRoute.
type DiscardRouteRecord struct {
	// Signed holds the inputs of this operation's signed ApplyRoute work.
	Signed [][]byte
	// Served holds the verified completed route work each route serves now.
	Served [][]byte
	// Pending is true while any signed ApplyRoute on the routes has no
	// Completed or Rejected receipt.
	Pending bool
	// Server is the workload target's host, the uid of its route backends.
	Server work.ID
}

// LockDiscardRoutes takes the route generation locks the shift signer takes,
// so a discard and a shift of the same candidate are decided one at a time.
func (tx *SigningStepTx) LockDiscardRoutes(ctx context.Context, routes []DockerRouteShift) error {
	for _, route := range routes {
		if err := lockRouteGeneration(ctx, tx.tx, tx.key.OrganizationID, route.ID); err != nil {
			return err
		}
	}
	return nil
}

// DiscardRoutes reads the signed route work a discard must not overlap.
func (tx *SigningStepTx) DiscardRoutes(ctx context.Context, target work.ID, routes []DockerRouteShift) (DiscardRouteRecord, error) {
	var record DiscardRouteRecord
	const failure = "could not read the route work of the discarded candidate"
	ids := make([]pgtype.UUID, 0, len(routes))
	for _, route := range routes {
		ids = append(ids, postgresID(route.ID))
	}
	rows, err := tx.tx.Query(ctx, `
SELECT i.canonical_input FROM step_signing_intents i
JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
WHERE (i.org_id,i.operation_id)=($1,$2) AND i.authorized_action='ApplyRoute' AND i.role='edge'
ORDER BY i.step_no,i.sequence_no`, postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)))
	if err != nil {
		return record, databaseError(failure, err)
	}
	if record.Signed, err = pgx.CollectRows(rows, pgx.RowTo[[]byte]); err != nil {
		return record, databaseError(failure, err)
	}
	var server pgtype.UUID
	err = tx.tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT FROM step_signing_intents i
    JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
    WHERE i.org_id=$1 AND i.resource_id=ANY($2::uuid[]) AND i.authorized_action='ApplyRoute' AND i.role='edge'
      AND NOT EXISTS (
          SELECT FROM work_receipts r
          WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no)
            AND r.phase IN ('Completed','Rejected'))
), (SELECT t.server_id FROM targets t WHERE (t.org_id,t.id)=($1,$3) AND t.runtime='docker')`,
		postgresID(tx.key.OrganizationID), ids, postgresID(target)).Scan(&record.Pending, &server)
	if err != nil {
		return record, databaseError(failure, err)
	}
	record.Server = server.Bytes
	if !server.Valid {
		return record, ErrNotFound
	}
	return record, nil
}

// OperationRetirements reads this operation's signed RetireRevision inputs on
// a workload target. A shift is refused once its candidate was discarded.
func (tx *SigningStepTx) OperationRetirements(ctx context.Context, target work.ID) ([][]byte, error) {
	const failure = "could not read the operation's retirements"
	rows, err := tx.tx.Query(ctx, `
SELECT i.canonical_input FROM step_signing_intents i
JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
WHERE (i.org_id,i.operation_id,i.target_id)=($1,$2,$3) AND i.authorized_action='RetireRevision' AND i.role='workload'`,
		postgresID(tx.key.OrganizationID), postgresID(work.ID(tx.key.OperationID)), postgresID(target))
	if err != nil {
		return nil, databaseError(failure, err)
	}
	inputs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	return inputs, databaseError(failure, err)
}

// LastCompletedRoute reads the latest signed route work on an approved route
// with its successful completion, for the signer to verify again.
func (tx *SigningStepTx) LastCompletedRoute(ctx context.Context, shift DockerRouteShift) (CarriedRoute, error) {
	return carriedRoute(ctx, tx.tx, tx.key.OrganizationID, work.ID(tx.key.OperationID), tx.key.Step, shift, work.ID{}, 0)
}
