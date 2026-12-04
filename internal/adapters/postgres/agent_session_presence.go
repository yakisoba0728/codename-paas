package postgres

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func (tx *AgentTx) OpenSession(ctx context.Context, session work.ID, address netip.Addr) error {
	tag, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET session_live_until=statement_timestamp()+interval '30 seconds', session_remote_address=$4
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3)`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session), sessionAddress(address))
	if err != nil {
		return databaseError("could not open agent session", err)
	}
	if tag.RowsAffected() != 1 {
		return errcode.AGENT003
	}
	return nil
}

func (tx *AgentTx) CloseSession(ctx context.Context, session work.ID) error {
	_, err := tx.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET session_live_until=NULL,session_remote_address=NULL,session_heartbeat_at=NULL,session_lease_acknowledged=false
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3) AND session_live_until IS NOT NULL`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session))
	return databaseError("could not close agent session", err)
}

func (tx *AgentTx) CheckActiveSession(ctx context.Context, session work.ID) error {
	var live bool
	err := tx.tx.QueryRow(ctx, `
SELECT EXISTS(SELECT FROM agent_progress_checkpoints
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3) AND session_live_until>statement_timestamp())`,
		postgresID(tx.scope.Org), postgresID(tx.scope.Agent), postgresID(session)).Scan(&live)
	if err != nil {
		return databaseError("could not check active agent session", err)
	}
	if !live {
		return errcode.AGENT003
	}
	return nil
}

// AdmitSession runs in the same signer transaction as a writable confirmation.
// A denied duplicate still commits the quarantine and closes the active session.
func (tx *AgentTx) AdmitSession(ctx context.Context, ref ports.IdentityQuarantineRef, session work.ID,
	incoming ports.IdentityConnection, overlapUntil time.Time,
) (bool, error) {
	var active work.ID
	var acknowledged, inOverlap bool
	var address netip.Addr
	err := tx.tx.QueryRow(ctx, `
SELECT active_session_id,session_lease_acknowledged,session_remote_address,statement_timestamp()<$5
FROM agent_progress_checkpoints
WHERE (org_id,agent_id,trust_generation,enrollment_generation)=($1,$2,$3,$4)
  AND session_live_until>statement_timestamp()`, postgresID(tx.scope.Org), postgresID(tx.scope.Agent),
		signedStepGeneration(uint64(ref.TrustGeneration)), signedStepGeneration(uint64(ref.EnrollmentGeneration)), overlapUntil).
		Scan(&active, &acknowledged, &address, &inOverlap)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, databaseError("could not read live agent session", err)
	}
	if active == session || (inOverlap && !acknowledged) {
		return true, nil
	}
	if inOverlap {
		return false, nil
	}
	incoming.Address = sessionAddress(incoming.Address)
	if err := tx.RecordQuarantine(ctx, ports.IdentityQuarantine{
		Ref: ref, Previous: ports.IdentityConnection{CertificateFingerprint: incoming.CertificateFingerprint, Address: address}, New: incoming,
	}); err != nil {
		return false, err
	}
	return false, tx.CloseSession(ctx, active)
}

func sessionAddress(address netip.Addr) netip.Addr {
	if address.IsValid() {
		return address
	}
	return netip.IPv4Unspecified()
}
