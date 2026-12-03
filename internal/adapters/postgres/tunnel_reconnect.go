package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const reconnectConnectorClaim = `
SELECT t.id,t.group_id,t.remote_id,t.generation::bigint,v.secret_id,v.id,
       n.server_id,n.id,a.id,a.enrollment_generation::bigint,o.policy_generation::bigint,
       k.key_id,k.public_key,c.expires_at,p.active_session_id,i.trust_generation::bigint
FROM tunnels t
JOIN organizations o ON o.id=t.org_id
JOIN installations i ON i.id=o.installation_id
JOIN placement_groups g ON (g.org_id,g.id)=(t.org_id,t.group_id)
JOIN targets n ON (n.org_id,n.server_id)=(g.org_id,g.edge_server_id)
JOIN placement_group_targets j ON (j.org_id,j.group_id,j.target_id)=(g.org_id,g.id,n.id)
JOIN servers s ON (s.org_id,s.id)=(g.org_id,g.edge_server_id)
JOIN agents a ON (a.org_id,a.target_id)=(n.org_id,n.id)
JOIN agent_progress_checkpoints p ON (p.org_id,p.agent_id,p.enrollment_generation,p.trust_generation)
    =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
JOIN agent_sealing_keys k ON (k.org_id,k.agent_id,k.enrollment_generation)=(a.org_id,a.id,a.enrollment_generation)
JOIN LATERAL (
    SELECT expires_at FROM agent_certificates
    WHERE org_id=a.org_id AND agent_id=a.id AND enrollment_generation=a.enrollment_generation
      AND trust_generation=a.trust_generation AND activated_at IS NOT NULL AND revoked_at IS NULL
      AND issued_at<=clock_timestamp() AND expires_at>clock_timestamp()
    ORDER BY expires_at DESC LIMIT 1
) c ON true
JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(t.org_id,t.connector_version_id,'connector') AND v.revoked_at IS NULL
JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
WHERE t.org_id=$1 AND t.group_id=$2 AND i.id=$3 AND ($4::uuid IS NULL OR t.id=$4)
  AND t.phase='Connected' AND t.observed_generation=t.generation AND t.remote_id IS NOT NULL
  AND NOT i.issuance_locked AND NOT i.restore_locked AND NOT i.upgrade_failed_locked
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')
  AND g.runtime='docker' AND n.runtime='docker' AND s.decommissioned_at IS NULL AND NOT s.isolation_degraded
  AND 'edge'=ANY(s.roles) AND a.approved_roles=ARRAY['edge']::agent_role[]
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.trust_generation=i.trust_generation
  AND k.retired_at IS NULL AND k.revoked_at IS NULL AND p.active_session_id IS NOT NULL
ORDER BY a.id LIMIT 2`

func readReconnectClaim(ctx context.Context, tx pgx.Tx, install, org, group, tunnel work.ID) (TunnelConnectorClaim, error) {
	rows, err := tx.Query(ctx, reconnectConnectorClaim, postgresID(org), postgresID(group), postgresID(install), optionalID(tunnel))
	if err != nil {
		return TunnelConnectorClaim{}, databaseError("could not read active connector reconciliation", err)
	}
	defer rows.Close()
	claim, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (TunnelConnectorClaim, error) {
		return scanReconnectClaim(row, install, org)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return TunnelConnectorClaim{}, nil
	}
	return claim, databaseError("could not read active connector reconciliation", err)
}

func optionalID(id work.ID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: id != (work.ID{})}
}

func scanReconnectClaim(row pgx.CollectableRow, install, org work.ID) (TunnelConnectorClaim, error) {
	var tunnel, group, remote, secret, version, server, target, agent, session pgtype.UUID
	var generation, enrollment, policy, trust int64
	var keyID, public []byte
	var expires time.Time
	err := row.Scan(&tunnel, &group, &remote, &generation, &secret, &version, &server, &target, &agent,
		&enrollment, &policy, &keyID, &public, &expires, &session, &trust)
	if err != nil {
		return TunnelConnectorClaim{}, err
	}
	if generation < 1 || generation > math.MaxInt64/8 || policy < 1 || enrollment < 1 || trust < 1 || len(keyID) != 32 || len(public) != 32 {
		return TunnelConnectorClaim{}, errcode.TUN001
	}
	return TunnelConnectorClaim{TunnelConnectorBinding: ports.TunnelConnectorBinding{
		Installation: install, Organization: org, Operation: tunnel.Bytes, Tunnel: tunnel.Bytes,
		Group: group.Bytes, Remote: remote.Bytes, Secret: secret.Bytes, Version: version.Bytes, Session: session.Bytes,
		Target: target.Bytes, Agent: agent.Bytes, Policy: work.Generation(policy), Trust: work.Generation(trust),
		Enrollment: work.Generation(enrollment), Generation: work.Generation(generation),
		Step: 4, Fence: work.ResourceFence(generation)*8 + 4, DeliveryKey: work.Digest(keyID),
	}, Server: server.Bytes, PublicKey: [32]byte(public), Expires: expires}, nil
}

func (store *Store) ActiveTunnelConnector(ctx context.Context, org, group work.ID) (TunnelConnectorClaim, ports.StorageCiphertext, error) {
	var claim TunnelConnectorClaim
	var payload ports.StorageCiphertext
	err := store.inWorkerTx(ctx, org, func(tx pgx.Tx, q *sqlgen.Queries) error {
		var err error
		claim, err = readReconnectClaim(ctx, tx, store.installation, org, group, work.ID{})
		if err != nil || claim.Session == (work.ID{}) {
			return err
		}
		row, err := q.ReadTunnelConnectorCredential(ctx, sqlgen.ReadTunnelConnectorCredentialParams{
			OrgID: postgresID(org), TunnelID: postgresID(claim.Tunnel), VersionID: postgresID(claim.Version),
			Generation: signedStepGeneration(uint64(claim.Generation)),
		})
		if err != nil || row.SecretID.Bytes != claim.Secret {
			return errors.Join(err, errcode.TUN001)
		}
		payload = ports.StorageCiphertext{KeyID: row.KeyID, Data: row.Ciphertext}
		return nil
	})
	return claim, payload, err
}

func (store *Store) SignConnectorReconnect(ctx context.Context, install, org, group, tunnel work.ID, raw []byte,
	public [32]byte, sign func(ports.TunnelConnectorBinding, EdgeSigningIntent) (EdgeSignedIntent, error)) (ports.SignedEnvelope, error) {
	if store.role != Signer || len(raw) == 0 || len(raw) > 16384 || sign == nil || tunnel == (work.ID{}) {
		return ports.SignedEnvelope{}, errcode.TUN001
	}
	var envelope ports.SignedEnvelope
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{OrgID: postgresID(org), InstallationID: postgresID(install)}); err != nil {
			return err
		}
		if err := q.ShareTrustLock(ctx, postgresID(install)); err != nil {
			return err
		}
		claim, err := readReconnectClaim(ctx, tx, install, org, group, tunnel)
		if err != nil || claim.Session == (work.ID{}) {
			return errors.Join(err, errcode.TUN001)
		}
		issued := time.Now().UTC().Truncate(time.Microsecond)
		expires := earliestEdgeTime(issued.Add(edgeSigningWindow), claim.Expires).Truncate(time.Microsecond)
		var nonce [32]byte
		rand.Read(nonce[:])
		intent := EdgeSigningIntent{Work: connectorEdgeWork(claim, raw), IssuedAt: issued, ExpiresAt: expires, Nonce: nonce,
			Fence: ports.LeaseFence{Attempt: 1, Token: claim.Fence}}
		if err := selectEdgeSigningKey(ctx, tx, &intent, public); err != nil {
			return err
		}
		signed, err := sign(claim.TunnelConnectorBinding, intent)
		envelope = signed.Envelope
		return err
	})
	return envelope, err
}
