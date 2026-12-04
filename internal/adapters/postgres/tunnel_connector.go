package postgres

import (
	"context"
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

type TunnelConnectorClaim struct {
	ports.TunnelConnectorBinding
	Server    work.ID
	PublicKey [32]byte
	Expires   time.Time
	connect   bool
}

// ConnectorRemoteAuthority is the signer's own evidence for a tunnel's remote
// identity: the first connector delivery it signed. Only an approved connect
// that has no such delivery yet may establish one.
type ConnectorRemoteAuthority struct {
	FirstSigned []byte
	Establish   bool
}

type ConnectorSigner func(ports.TunnelConnectorBinding, ConnectorRemoteAuthority, EdgeSigningIntent) (EdgeSignedIntent, error)

// connectorEdgeJoins resolves the approved edge agent of the tunnel's group.
const connectorEdgeJoins = `
JOIN placement_groups g ON (g.org_id,g.id)=(t.org_id,t.group_id)
JOIN targets n ON (n.org_id,n.server_id)=(g.org_id,g.edge_server_id)
JOIN placement_group_targets j ON (j.org_id,j.group_id,j.target_id)=(g.org_id,g.id,n.id)
JOIN servers s ON (s.org_id,s.id)=(g.org_id,g.edge_server_id)
JOIN agents a ON (a.org_id,a.target_id)=(n.org_id,n.id)
JOIN agent_sealing_keys k ON (k.org_id,k.agent_id,k.enrollment_generation)=(a.org_id,a.id,a.enrollment_generation)
JOIN LATERAL (
  SELECT expires_at FROM agent_certificates
  WHERE org_id=a.org_id AND agent_id=a.id AND enrollment_generation=a.enrollment_generation
    AND trust_generation=a.trust_generation AND activated_at IS NOT NULL AND revoked_at IS NULL
    AND issued_at<=clock_timestamp() AND expires_at>clock_timestamp()
  ORDER BY expires_at DESC LIMIT 1
) c ON true`

const connectorEdgeApproved = `
  AND g.runtime='docker' AND n.runtime='docker' AND s.decommissioned_at IS NULL
  AND 'edge'=ANY(s.roles) AND a.approved_roles=ARRAY['edge']::agent_role[]
  AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL AND a.trust_generation=i.trust_generation
  AND k.retired_at IS NULL AND k.revoked_at IS NULL`

// connectorAuthority selects what a role may consult beyond the API-written
// approval. The worker narrows its own proposals by its observations; the
// signer holds no privilege on those columns and takes the remote tunnel
// identity from its own ledger instead.
type connectorAuthority struct{ remote, operation, reconnect string }

var (
	workerConnectorAuthority = connectorAuthority{
		remote: "t.remote_id",
		operation: ` AND NOT s.isolation_degraded
  AND t.phase=CASE o.action WHEN 'planTunnelConnect' THEN 'Provisioning' WHEN 'planTunnelRotate' THEN 'Rotating' ELSE 'Deleting' END`,
		reconnect: ` AND NOT s.isolation_degraded
  AND t.phase='Connected' AND t.observed_generation=t.generation AND t.remote_id IS NOT NULL`,
	}
	signerConnectorAuthority = connectorAuthority{
		remote: "NULL::uuid",
		reconnect: ` AND NOT EXISTS (SELECT FROM operations active
    WHERE (active.org_id,active.subject_id)=(t.org_id,t.id)
      AND active.action IN ('planTunnelConnect','planTunnelRotate','planTunnelDelete')
      AND active.phase NOT IN ('Succeeded','Failed','Cancelled','PartiallyApplied'))`,
	}
)

func (store *Store) connectorAuthority() connectorAuthority {
	if store.role == Signer {
		return signerConnectorAuthority
	}
	return workerConnectorAuthority
}

func (a connectorAuthority) operationClaim() string {
	return `
SELECT t.id,t.group_id,` + a.remote + `,t.generation::bigint,v.secret_id,v.id,
       n.server_id,n.id,a.id,a.enrollment_generation::bigint,o.policy_generation::bigint,
       k.key_id,k.public_key,c.expires_at,o.action,o.plan_id
FROM operations o
JOIN change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
JOIN operation_authorizations auth ON (auth.org_id,auth.operation_id)=(o.org_id,o.id)
JOIN memberships member ON (member.org_id,member.user_id)=(o.org_id,auth.principal_user_id)
JOIN users u ON u.id=member.user_id
LEFT JOIN api_tokens token ON (token.org_id,token.id,token.issued_by)=(o.org_id,auth.principal_token_id,u.id)
JOIN organizations org ON org.id=o.org_id
JOIN installations i ON i.id=org.installation_id
JOIN operation_steps parent ON (parent.org_id,parent.operation_id,parent.step_no)=(o.org_id,o.id,1)
JOIN tunnels t ON (t.org_id,t.id)=(o.org_id,o.subject_id)` + connectorEdgeJoins + `
LEFT JOIN secret_versions v ON (v.org_id,v.id,v.purpose)=(t.org_id,t.connector_version_id,'connector') AND v.revoked_at IS NULL
LEFT JOIN secret_refs r ON (r.org_id,r.id)=(v.org_id,v.secret_id) AND r.archived_at IS NULL AND NOT r.needs_review
WHERE o.org_id=$1 AND o.id=$2 AND i.id=$3 AND o.trust_generation=$4 AND i.trust_generation=$4
  AND o.scope_kind='organization' AND o.authority='managed' AND o.phase IN ('Queued','Prepare')
  AND o.cancel_requested_at IS NULL AND NOT i.restore_locked AND NOT i.upgrade_failed_locked
  AND i.issuance_lock_reason IS DISTINCT FROM 'cp-history-regressed'
  AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')
  AND p.phase='Applied' AND p.action=o.action AND p.subject_id=o.subject_id
  AND p.trust_generation=o.trust_generation AND p.base_policy_generation=o.policy_generation
  AND o.policy_generation=org.policy_generation AND member.role='admin' AND member.revoked_at IS NULL AND u.disabled_at IS NULL
  AND (auth.principal_token_id IS NULL OR
       (token.kind='ai' AND token.id=o.authority_ref AND token.id=p.actor_id AND token.revoked_at IS NULL
        AND token.credential_generation=u.credential_generation AND token.trust_generation=o.trust_generation
        AND token.expires_at>clock_timestamp() AND token.project_id IS NULL AND token.environment_id IS NULL AND token.application_id IS NULL
        AND 'providers:write'=ANY(token.scope_names) AND 'routes'=ANY(token.toolsets) AND NOT org.ai_write_disabled))
  AND parent.completed_at IS NULL AND parent.lease_expires_at>clock_timestamp()
  AND parent.lease_holder=$5 AND parent.agent_id IS NULL
  AND ((o.action='planTunnelConnect' AND t.delete_operation_id IS NULL AND r.id IS NOT NULL AND $6=2)
    OR (o.action='planTunnelRotate' AND t.delete_operation_id IS NULL AND r.id IS NOT NULL AND $6 IN (2,3))
    OR (o.action='planTunnelDelete' AND t.delete_operation_id=o.id AND $6=2))` + connectorEdgeApproved + a.operation + `
ORDER BY a.id LIMIT 2`
}

func (store *Store) loadTunnelConnectorClaim(ctx context.Context, tx pgx.Tx, installation work.ID, key ports.StepKey) (TunnelConnectorClaim, error) {
	if err := bindRoutePrincipal(ctx, tx, key); err != nil {
		return TunnelConnectorClaim{}, err
	}
	rows, err := tx.Query(ctx, store.connectorAuthority().operationClaim(), postgresID(key.OrganizationID), postgresID(work.ID(key.OperationID)),
		postgresID(installation), signedStepGeneration(uint64(key.TrustGeneration)), postgresID(key.HolderID), signedStepNumber(uint32(key.Step)))
	if err != nil {
		return TunnelConnectorClaim{}, databaseError("could not read tunnel connector claim", err)
	}
	defer rows.Close()
	value, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (TunnelConnectorClaim, error) {
		return scanTunnelConnectorClaim(row, installation, key)
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, pgx.ErrTooManyRows) {
		return TunnelConnectorClaim{}, errcode.TUN001
	}
	return value, databaseError("could not read tunnel connector claim", err)
}

func scanTunnelConnectorClaim(row pgx.CollectableRow, installation work.ID, key ports.StepKey) (TunnelConnectorClaim, error) {
	var tunnel, group, remote, secret, version, server, target, agent, plan pgtype.UUID
	var generation, enrollment, policy int64
	var keyID, public []byte
	var expires time.Time
	var action string
	err := row.Scan(&tunnel, &group, &remote, &generation, &secret, &version, &server, &target, &agent,
		&enrollment, &policy, &keyID, &public, &expires, &action, &plan)
	if err != nil {
		return TunnelConnectorClaim{}, err
	}
	if generation < 1 || generation > math.MaxInt64/8 || policy < 1 || enrollment < 1 || len(keyID) != 32 || len(public) != 32 {
		return TunnelConnectorClaim{}, errcode.TUN001
	}
	// The API attaches the version it derived from this plan, so a match binds
	// the delivery to this approval without the worker's phase marker.
	if action != "planTunnelDelete" && version.Bytes != providerWorkID(plan.Bytes, "connector-version") {
		return TunnelConnectorClaim{}, errcode.TUN001
	}
	binding := ports.TunnelConnectorBinding{
		Installation: installation, Organization: key.OrganizationID, Operation: work.ID(key.OperationID),
		Agent: agent.Bytes, Target: target.Bytes, Tunnel: tunnel.Bytes, Group: group.Bytes, Remote: remote.Bytes,
		Secret: secret.Bytes, Version: version.Bytes, DeliveryKey: work.Digest(keyID),
		Generation: work.Generation(generation), Policy: work.Generation(policy), Trust: key.TrustGeneration,
		Enrollment: work.Generation(enrollment), Fence: work.ResourceFence(generation)*8 + work.ResourceFence(key.Step), Step: key.Step,
		Retire: key.Step == 3 || action == "planTunnelDelete",
	}
	if action == "planTunnelDelete" {
		binding.Version = work.ID{}
	}
	return TunnelConnectorClaim{TunnelConnectorBinding: binding, Server: server.Bytes, PublicKey: [32]byte(public), Expires: expires,
		connect: action == "planTunnelConnect"}, nil
}

func (store *Store) TunnelConnectorClaim(ctx context.Context, parent ports.LeaseFence, step work.StepNumber) (TunnelConnectorClaim, error) {
	var claim TunnelConnectorClaim
	err := store.inWorkerTx(ctx, parent.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.tunnelWorkFenced(ctx, q, parent); err != nil {
			return err
		}
		key := parent.Key
		key.Step = step
		var err error
		claim, err = store.loadTunnelConnectorClaim(ctx, tx, store.installation, key)
		return err
	})
	return claim, err
}

func connectorEdgeWork(claim TunnelConnectorClaim, raw []byte) EdgeWork {
	c := claim.TunnelConnectorBinding
	action := "EnsureTunnelConnector"
	if c.Retire {
		action = "RetireTunnelConnector"
	}
	return EdgeWork{Binding: ports.EdgeWorkBinding{
		Installation: c.Installation, Organization: c.Organization, Operation: c.Operation, Target: c.Target, Agent: c.Agent,
		Route: c.Tunnel, Group: c.Group, Generation: c.Generation, Policy: c.Policy, Trust: c.Trust,
		Enrollment: c.Enrollment, Fence: c.Fence, Step: c.Step,
	}, CanonicalInput: raw, action: action}
}

func (store *Store) PrepareTunnelConnector(ctx context.Context, fence ports.LeaseFence, claim TunnelConnectorClaim, raw []byte) error {
	if !validEdgeFence(fence) || len(raw) == 0 || len(raw) > 16384 {
		return errcode.TUN001
	}
	return store.inWorkerTx(ctx, fence.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		step, err := store.lockStep(ctx, q, fence.Key)
		if err != nil {
			return err
		}
		if !sameLease(step, fence) || step.AgentID.Bytes != claim.Agent || step.TargetID.Bytes != claim.Target {
			return ErrFenceLost
		}
		current, err := store.loadTunnelConnectorClaim(ctx, tx, store.installation, fence.Key)
		if err != nil || current != claim {
			return errors.Join(err, errcode.TUN001)
		}
		return insertEdgeIntent(ctx, tx, connectorEdgeWork(current, raw), fence, current.Expires)
	})
}

func (store *Store) SignTunnelConnector(ctx context.Context, installation work.ID, step ports.ApprovedStepRef,
	public [32]byte, sign ConnectorSigner) (ports.SignedEnvelope, error) {
	if store.role != Signer || sign == nil || step.Key != step.Fence.Key || !validEdgeFence(step.Fence) {
		return ports.SignedEnvelope{}, errcode.AGENT003
	}
	var output ports.SignedEnvelope
	err := store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		q := sqlgen.New(tx)
		if err := q.BindWorkerScope(ctx, sqlgen.BindWorkerScopeParams{
			OrgID: postgresID(step.Key.OrganizationID), InstallationID: postgresID(installation),
		}); err != nil {
			return databaseError("could not bind connector signing scope", err)
		}
		if err := q.ShareTrustLock(ctx, postgresID(installation)); err != nil {
			return databaseError("could not lock connector signing trust", err)
		}
		if err := lockNodeRevocation(ctx, tx, step.Key.OrganizationID, false); err != nil {
			return err
		}
		claim, err := store.loadTunnelConnectorClaim(ctx, tx, installation, step.Key)
		if err != nil {
			return err
		}
		approved := connectorEdgeWork(claim, nil)
		intent, err := loadEdgeSigningIntent(ctx, tx, approved, step.Fence, claim.Expires)
		if err != nil {
			return err
		}
		remote, err := connectorRemoteAuthority(ctx, tx, claim)
		if err != nil {
			return err
		}
		output, err = signEdgeIntent(ctx, tx, intent, public, func(intent EdgeSigningIntent) (EdgeSignedIntent, error) {
			return sign(claim.TunnelConnectorBinding, remote, intent)
		})
		return err
	})
	return output, err
}

func connectorRemoteAuthority(ctx context.Context, tx pgx.Tx, claim TunnelConnectorClaim) (ConnectorRemoteAuthority, error) {
	authority := ConnectorRemoteAuthority{Establish: claim.connect}
	if claim.Retire {
		return authority, nil
	}
	err := tx.QueryRow(ctx, `SELECT p.canonical_input FROM step_signing_intents p
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE p.org_id=$1 AND p.resource_id=$2 AND p.role='edge' AND p.authorized_action='EnsureTunnelConnector'
ORDER BY p.resource_generation,p.resource_fence,e.signed_at,p.operation_id,p.sequence_no LIMIT 1`,
		postgresID(claim.Organization), postgresID(claim.Tunnel)).Scan(&authority.FirstSigned)
	if errors.Is(err, pgx.ErrNoRows) {
		return authority, nil
	}
	return authority, databaseError("could not read signed connector deliveries", err)
}

func (store *Store) TunnelConnectorReceipt(ctx context.Context, parent ports.LeaseFence, child work.StepNumber) ([]byte, []byte, error) {
	var body, signature []byte
	err := store.inWorkerTx(ctx, parent.Key.OrganizationID, func(tx pgx.Tx, q *sqlgen.Queries) error {
		if _, err := store.tunnelWorkFenced(ctx, q, parent); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT r.report_signing_bytes,r.report_signature FROM work_receipts r
JOIN operation_steps s USING (org_id,operation_id,step_no)
WHERE r.org_id=$1 AND r.operation_id=$2 AND r.step_no=$3 AND s.completed_at IS NOT NULL
  AND r.attempt=s.attempt AND r.phase IN ('Completed','Rejected','ResultUnknown')`,
			postgresID(parent.Key.OrganizationID), postgresID(work.ID(parent.Key.OperationID)), signedStepNumber(uint32(child))).Scan(&body, &signature)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return databaseError("could not read connector receipt", err)
	})
	return body, signature, err
}
