package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type GatewayNode struct {
	Peer                   ports.PeerIdentity
	Enrollment, Generation work.Generation
	Serial, Leaf           []byte
	IdentityDigest         work.Digest
}

type GatewayNodeState struct {
	Runtime            string
	Roles              []string
	Policy             work.Generation
	CurrentCertificate bool
	Expires            time.Time
	Active             work.ID
	Head               ports.JournalCheckpoint
}

type GatewayWatermark struct {
	Resource   work.ID
	Generation work.Generation
}

type GatewayReceipt struct {
	Operation work.ID
	Step      uint32
	Sequence  uint64
	Digest    work.Digest
	Phase     string
}

type GatewaySessionTx struct {
	tx    pgx.Tx
	node  GatewayNode
	State GatewayNodeState
}

func (store *Store) InGatewaySession(ctx context.Context, node GatewayNode, run func(*GatewaySessionTx) error) error {
	if store.role != Signer || run == nil || node.Peer.InstallationID == (work.ID{}) || node.Peer.OrganizationID == (work.ID{}) ||
		node.Peer.AgentID == (work.ID{}) || node.Peer.TargetID == (work.ID{}) || node.Enrollment == 0 || node.Generation == 0 ||
		len(node.Serial) == 0 || len(node.Serial) > 20 || len(node.Leaf) == 0 || sha256.Sum256(node.Leaf) != node.Peer.CertificateDigest {
		return errcode.AGENT003
	}
	return store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindIdentityOrganization(ctx, postgresID(node.Peer.OrganizationID)); err != nil {
			return databaseError("could not bind node organization", err)
		}
		if err := q.BindInstallation(ctx, postgresID(node.Peer.InstallationID)); err != nil {
			return databaseError("could not bind node installation", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(node.Peer.InstallationID)); err != nil {
			return databaseError("could not lock node trust", err)
		}
		if err := lockAgentReceipts(ctx, tx, node.Peer.OrganizationID, node.Peer.AgentID); err != nil {
			return err
		}
		if err := lockAgentIdentity(ctx, tx, node.Peer.InstallationID, node.Peer.OrganizationID, node.Peer.AgentID); err != nil {
			return databaseError("could not serialize node session", err)
		}
		bound := &GatewaySessionTx{tx: tx, node: node}
		if err := bound.read(ctx); err != nil {
			return err
		}
		return run(bound)
	})
}

func (s *GatewaySessionTx) read(ctx context.Context) error {
	n, state := s.node, &s.State
	err := s.tx.QueryRow(ctx, `SELECT t.runtime::text,a.approved_roles::text[],o.policy_generation,c.expires_at,
		COALESCE(c.serial = (
			SELECT cert.serial FROM agent_certificates AS cert
			WHERE (cert.org_id,cert.agent_id,cert.trust_generation,cert.enrollment_generation)
				= (c.org_id,c.agent_id,c.trust_generation,c.enrollment_generation)
				AND cert.activated_at IS NOT NULL
			ORDER BY cert.activated_at DESC, cert.issued_at DESC, cert.serial DESC LIMIT 1
		), false)
		FROM agents a JOIN agent_certificates c ON (c.org_id,c.agent_id)=(a.org_id,a.id)
		JOIN targets t ON (t.org_id,t.id)=(a.org_id,a.target_id) JOIN organizations o ON o.id=a.org_id
		JOIN installations i ON i.id=$1
		WHERE a.org_id=$2 AND a.id=$3 AND a.target_id=$4 AND c.serial=$5
		AND substring(c.certificate_chain_der FOR octet_length($6::bytea))=$6
		AND a.public_key_fingerprint=$7 AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND c.revoked_at IS NULL
		AND c.issued_at<=clock_timestamp() AND c.expires_at>clock_timestamp()
		AND a.enrollment_generation=$8 AND c.enrollment_generation=$8 AND a.trust_generation=$9
		AND c.trust_generation=$9 AND i.trust_generation=$9
		AND NOT EXISTS (SELECT FROM agent_identity_quarantines AS quarantine
			WHERE (quarantine.org_id,quarantine.agent_id,quarantine.trust_generation,quarantine.enrollment_generation)
			  = (a.org_id,a.id,a.trust_generation,a.enrollment_generation) AND quarantine.released_at IS NULL)
		AND NOT(i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
		AND NOT EXISTS(SELECT FROM recovery_states r WHERE r.installation_id=i.id AND r.stage<>'unlocked')`,
		postgresID(n.Peer.InstallationID), postgresID(n.Peer.OrganizationID), postgresID(n.Peer.AgentID), postgresID(n.Peer.TargetID),
		n.Serial, n.Leaf, n.IdentityDigest[:], n.Enrollment, n.Generation).Scan(&state.Runtime, &state.Roles, &state.Policy, &state.Expires, &state.CurrentCertificate)
	if err != nil {
		return gatewaySessionLookup(err)
	}
	var digest []byte
	err = s.tx.QueryRow(ctx, `SELECT active_session_id,journal_instance,counter,journal_digest
		FROM agent_progress_checkpoints WHERE org_id=$1 AND agent_id=$2 AND trust_generation=$3 AND enrollment_generation=$4`,
		postgresID(n.Peer.OrganizationID), postgresID(n.Peer.AgentID), n.Generation, n.Enrollment).
		Scan(&state.Active, &state.Head.Instance, &state.Head.Counter, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return gatewaySessionLookup(err)
	}
	if len(digest) != len(state.Head.Digest) {
		return errcode.AGENT003
	}
	state.Head.Digest = work.Digest(digest)
	return nil
}

func gatewaySessionLookup(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.AGENT003
	}
	return databaseError("could not read signer session authority", err)
}

func (s *GatewaySessionTx) WorkKey(ctx context.Context, public []byte, from, until time.Time) (string, error) {
	var key string
	err := s.tx.QueryRow(ctx, `SELECT key_id FROM trust_keys WHERE installation_id=$1 AND trust_generation=$2
		AND public_key=$3 AND purpose='work-signing' AND revoked_at IS NULL AND not_before<=$4 AND expires_at>=$5
		ORDER BY key_id LIMIT 1`, postgresID(s.node.Peer.InstallationID), s.node.Generation, public, from, until).Scan(&key)
	return key, gatewaySessionLookup(err)
}

func (s *GatewaySessionTx) ReadWatermarks(ctx context.Context) ([]GatewayWatermark, error) {
	n := s.node
	rows, err := s.tx.Query(ctx, `SELECT resource_id,max(max_generation) FROM (
		SELECT resource_id,max_generation FROM agent_receipt_watermarks WHERE org_id=$1 AND agent_id=$2
		UNION ALL
		SELECT i.resource_id,i.resource_generation FROM step_signing_intents i JOIN work_receipts r
		  USING (org_id,operation_id,step_no,sequence_no)
		WHERE i.org_id=$1 AND i.agent_id=$2 AND i.trust_generation=$3 AND i.enrollment_generation=$4
		  AND r.phase='Completed' AND r.result_code IS NULL AND r.report_counter<=$5
		) committed GROUP BY resource_id ORDER BY resource_id LIMIT 2049`,
		postgresID(n.Peer.OrganizationID), postgresID(n.Peer.AgentID), n.Generation, n.Enrollment, s.State.Head.Counter)
	if err != nil {
		return nil, gatewaySessionLookup(err)
	}
	result, err := pgx.CollectRows(rows, pgx.RowToStructByPos[GatewayWatermark])
	if len(result) > 2048 {
		return nil, errcode.AGENT003
	}
	return result, gatewaySessionLookup(err)
}

func (s *GatewaySessionTx) Confirm(ctx context.Context, session, instance work.ID, schema uint32, edgeBinding bool) error {
	if session == (work.ID{}) || instance == (work.ID{}) || schema == 0 || schema > math.MaxInt32 ||
		(s.State.Head.Instance != (work.ID{}) && instance != s.State.Head.Instance) {
		return errcode.AGENT003
	}
	n := s.node
	rows, err := s.tx.Exec(ctx, `INSERT INTO agent_progress_checkpoints(org_id,agent_id,enrollment_generation,trust_generation,
		journal_instance,counter,journal_digest,active_session_id,observed_at,journal_schema_version,edge_route_binding_capable)
		VALUES($1,$2,$3,$4,$5,0,decode(repeat('00',32),'hex'),$6,clock_timestamp(),$7,$8)
		ON CONFLICT (org_id,agent_id) DO UPDATE SET active_session_id=excluded.active_session_id, observed_at=excluded.observed_at,
		  session_live_until=NULL, session_remote_address=NULL, session_heartbeat_at=NULL, session_lease_acknowledged=false,
		  renewal_replay_session=NULL, renewal_replay_for=NULL, renewal_replay_until=NULL,
		  renewal_replay_through=NULL, renewal_replay_after=NULL,
		  observation_heartbeat_sequence=CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
		    THEN agent_progress_checkpoints.observation_heartbeat_sequence ELSE 0 END,
		  observation_lease_until=CASE WHEN agent_progress_checkpoints.active_session_id=excluded.active_session_id
		    THEN agent_progress_checkpoints.observation_lease_until END,
		  edge_route_binding_capable=excluded.edge_route_binding_capable,
		  journal_instance=excluded.journal_instance, enrollment_generation=excluded.enrollment_generation,
		  trust_generation=excluded.trust_generation,journal_schema_version=excluded.journal_schema_version,
          journal_proven_counter=CASE WHEN (agent_progress_checkpoints.trust_generation,
            agent_progress_checkpoints.enrollment_generation,agent_progress_checkpoints.journal_instance)=($4,$3,$5)
            THEN agent_progress_checkpoints.journal_proven_counter END,
          journal_proven_at=CASE WHEN (agent_progress_checkpoints.trust_generation,
            agent_progress_checkpoints.enrollment_generation,agent_progress_checkpoints.journal_instance)=($4,$3,$5)
            THEN agent_progress_checkpoints.journal_proven_at END,
		  counter=CASE WHEN agent_progress_checkpoints.trust_generation=$4 AND agent_progress_checkpoints.enrollment_generation=$3
		    THEN agent_progress_checkpoints.counter ELSE excluded.counter END,
		  journal_digest=CASE WHEN agent_progress_checkpoints.trust_generation=$4 AND agent_progress_checkpoints.enrollment_generation=$3
		    THEN agent_progress_checkpoints.journal_digest ELSE excluded.journal_digest END`,
		postgresID(n.Peer.OrganizationID), postgresID(n.Peer.AgentID), n.Enrollment, n.Generation, postgresID(instance), postgresID(session), schema, edgeBinding)
	if err != nil || rows.RowsAffected() != 1 {
		return errors.Join(errcode.AGENT003, gatewaySessionLookup(err))
	}
	return nil
}

func (s *GatewaySessionTx) RecordObservationWatermarks(ctx context.Context, heartbeat uint64, marks []ObservationWatermark, expires time.Time) error {
	return s.SessionLedger().RecordObservationWatermarks(ctx, s.State.Active, heartbeat, marks, expires)
}

func (s *GatewaySessionTx) SessionLedger() *AgentTx {
	n := s.node.Peer
	return &AgentTx{tx: s.tx, scope: AgentScope{Installation: n.InstallationID, Org: n.OrganizationID, Agent: n.AgentID}}
}

// Ack proves a worker-committed receipt and advances the signer-owned journal floor.
func (s *GatewaySessionTx) Ack(ctx context.Context, counter uint64) (GatewayReceipt, error) {
	n := s.node
	if counter == 0 || counter > math.MaxInt64 || counter > s.State.Head.Counter+1 {
		return GatewayReceipt{}, errcode.AGENT003
	}
	rows, err := s.tx.Query(ctx, `SELECT r.operation_id,r.step_no,r.sequence_no,r.work_digest,r.phase,r.report_content_digest
		FROM work_receipts r JOIN step_signing_intents i USING(org_id,operation_id,step_no,sequence_no)
		WHERE r.org_id=$1 AND r.agent_id=$2 AND i.trust_generation=$3 AND i.enrollment_generation=$4 AND r.report_counter=$5 LIMIT 2`,
		postgresID(n.Peer.OrganizationID), postgresID(n.Peer.AgentID), n.Generation, n.Enrollment, counter)
	if err != nil {
		return GatewayReceipt{}, gatewaySessionLookup(err)
	}
	record, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (gatewayReceiptRow, error) {
		var r gatewayReceiptRow
		var digest, content []byte
		if err := row.Scan(&r.Operation, &r.Step, &r.Sequence, &digest, &r.Phase, &content); err != nil {
			return gatewayReceiptRow{}, err
		}
		if len(digest) != len(r.Digest) || len(content) != len(r.content) {
			return gatewayReceiptRow{}, errcode.AGENT003
		}
		r.Digest, r.content = work.Digest(digest), work.Digest(content)
		return r, nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return GatewayReceipt{}, errcode.RES001
	}
	if err != nil {
		return GatewayReceipt{}, gatewaySessionLookup(err)
	}
	if counter > s.State.Head.Counter {
		if err := s.advance(ctx, counter, record.content); err != nil {
			return GatewayReceipt{}, err
		}
	}
	return record.GatewayReceipt, nil
}

type gatewayReceiptRow struct {
	GatewayReceipt
	content work.Digest
}

func (s *GatewaySessionTx) advance(ctx context.Context, counter uint64, content work.Digest) error {
	prev := s.State.Head.Digest
	head := sha256.Sum256(append(prev[:], content[:]...))
	tag, err := s.tx.Exec(ctx, `UPDATE agent_progress_checkpoints SET counter=$3,journal_digest=$4,observed_at=clock_timestamp()
		WHERE org_id=$1 AND agent_id=$2 AND active_session_id=$5 AND counter=$6`,
		postgresID(s.node.Peer.OrganizationID), postgresID(s.node.Peer.AgentID), counter, head[:], postgresID(s.State.Active), s.State.Head.Counter)
	if err != nil || tag.RowsAffected() != 1 {
		return errors.Join(errcode.AGENT003, gatewaySessionLookup(err))
	}
	s.State.Head.Counter, s.State.Head.Digest = counter, head
	return nil
}
