package postgres

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ClusterGatewayBinding is the API-approved configuration that the signer can vouch for.
type ClusterGatewayBinding struct {
	Namespace, GatewayNamespace, GatewayName, Listener string
}

func (s *AgentTx) ClusterGatewayBindings(ctx context.Context, target work.ID) ([]ClusterGatewayBinding, error) {
	rows, err := s.tx.Query(ctx, `
SELECT b.namespace::text,b.gateway_namespace::text,b.gateway_name::text,b.gateway_listener::text
FROM cluster_bindings b JOIN targets t ON (t.org_id,t.cluster_id)=(b.org_id,b.cluster_id)
JOIN clusters cluster ON (cluster.org_id,cluster.id)=(t.org_id,t.cluster_id) AND cluster.decommissioned_at IS NULL
WHERE (t.org_id,t.id)=($1,$2) AND t.runtime='kubernetes' AND b.gateway_listener IS NOT NULL`,
		postgresID(s.scope.Org), postgresID(target))
	if err != nil {
		return nil, databaseError("could not read connector bindings", err)
	}
	bindings, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ClusterGatewayBinding])
	return bindings, databaseError("could not read connector bindings", err)
}

func (s *AgentTx) ConfirmClusterBinding(ctx context.Context, session work.ID, capability string) error {
	tag, err := s.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints SET cluster_binding_capability=$4
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3)
  AND (cluster_binding_capability IS NULL OR cluster_binding_capability=$4)`,
		postgresID(s.scope.Org), postgresID(s.scope.Agent), postgresID(session), capability)
	return clusterVerificationUpdate(tag.RowsAffected(), err)
}

func (s *AgentTx) ClusterBindingCapability(ctx context.Context, session work.ID) (string, error) {
	var capability string
	err := s.tx.QueryRow(ctx, `
SELECT coalesce(cluster_binding_capability,'') FROM agent_progress_checkpoints
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3)`,
		postgresID(s.scope.Org), postgresID(s.scope.Agent), postgresID(session)).Scan(&capability)
	return capability, rowError("could not read the confirmed cluster binding", err)
}

func (s *AgentTx) RecordClusterVerification(ctx context.Context, session work.ID, sequence uint64, observed time.Time, verified bool) error {
	tag, err := s.tx.Exec(ctx, `
UPDATE agent_progress_checkpoints
SET cluster_verification_sequence=$4, cluster_verified_at=CASE WHEN $5 THEN least($6,clock_timestamp()) ELSE NULL END
WHERE (org_id,agent_id,active_session_id)=($1,$2,$3)
  AND docker_workload_lease_until>statement_timestamp()
  AND cluster_binding_capability IS NOT NULL AND cluster_verification_sequence < $4`,
		postgresID(s.scope.Org), postgresID(s.scope.Agent), postgresID(session), signedStepGeneration(sequence), verified, timestamp(observed))
	return clusterVerificationUpdate(tag.RowsAffected(), err)
}

func clusterVerificationUpdate(rows int64, err error) error {
	if err != nil {
		return databaseError("could not record connector verification", err)
	}
	if rows != 1 {
		return errcode.AGENT003
	}
	return nil
}

type ClusterVerification struct {
	Target, Agent work.ID
	Binding       ClusterGatewayBinding
	Capability    string
	Checked       time.Time
}

func (store *Store) ClusterVerification(ctx context.Context, scope ports.TenantScope, cluster work.ID, freshAfter time.Time) (ClusterVerification, error) {
	var result ClusterVerification
	err := store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := tx.(*tenantTx).raw.Query(ctx, `
SELECT t.id,a.id,b.namespace::text,b.gateway_namespace::text,b.gateway_name::text,b.gateway_listener::text,
       p.cluster_binding_capability,p.cluster_verified_at
FROM targets t
JOIN clusters cluster ON (cluster.org_id,cluster.id)=(t.org_id,t.cluster_id) AND cluster.decommissioned_at IS NULL
JOIN organizations o ON o.id=t.org_id
JOIN installations i ON i.id=o.installation_id AND i.id=$4
LEFT JOIN cluster_bindings b ON (b.org_id,b.cluster_id)=(t.org_id,t.cluster_id)
LEFT JOIN agents a ON (a.org_id,a.target_id)=(t.org_id,t.id) AND a.approved_at IS NOT NULL AND a.revoked_at IS NULL
    AND a.approved_roles=ARRAY['cluster-connector']::agent_role[]
LEFT JOIN agent_progress_checkpoints p ON (p.org_id,p.agent_id,p.enrollment_generation,p.trust_generation)
    =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
    AND p.docker_workload_lease_until>statement_timestamp() AND p.cluster_verified_at>$3
    AND a.trust_generation=i.trust_generation AND NOT (i.issuance_locked OR i.restore_locked OR i.upgrade_failed_locked)
    AND EXISTS (SELECT FROM agent_certificates c WHERE (c.org_id,c.agent_id,c.enrollment_generation,c.trust_generation)
        =(a.org_id,a.id,a.enrollment_generation,a.trust_generation)
        AND c.activated_at IS NOT NULL AND c.revoked_at IS NULL AND c.expires_at>statement_timestamp())
WHERE (t.org_id,t.cluster_id)=($1,$2) AND t.runtime='kubernetes'
LIMIT 2`, postgresID(scope.Ref().OrganizationID), postgresID(cluster), timestamp(freshAfter), postgresID(scope.Ref().InstallationID))
		if err != nil {
			return databaseError("could not read cluster verification", err)
		}
		rowsScanned, err := pgx.CollectRows(rows, pgx.RowToStructByPos[clusterVerificationRow])
		if err != nil {
			return databaseError("could not read cluster verification", err)
		}
		if len(rowsScanned) == 0 {
			return errcode.RES001
		}
		if len(rowsScanned) != 1 {
			return errcode.RUN002
		}
		row := rowsScanned[0]
		result = ClusterVerification{
			Target: row.Target.Bytes, Agent: row.Agent.Bytes, Checked: row.Checked.Time, Capability: row.Capability.String,
			Binding: ClusterGatewayBinding{row.Namespace.String, row.GatewayNamespace.String, row.Gateway.String, row.Listener.String},
		}
		return nil
	})
	return result, err
}

type clusterVerificationRow struct {
	Target, Agent                                              pgtype.UUID
	Namespace, GatewayNamespace, Gateway, Listener, Capability pgtype.Text
	Checked                                                    pgtype.Timestamptz
}
