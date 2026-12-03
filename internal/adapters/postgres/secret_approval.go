package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

// ConsumeSecretApproval consumes the approval within the caller's apply transaction.
// The caller must propagate any later apply error so this change rolls back with it.
func (store *Store) ConsumeSecretApproval(ctx context.Context, transaction ports.TenantTx, plan ports.PlanRef, approval ports.ApprovedValueRef, stage ports.StagedValueRef) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != store || store.role != API || tx.session.scope.Subject().Kind() != model.SubjectHuman {
		return errcode.AUTH002
	}
	scope := tx.session.scope.Ref()
	installation := postgresID(scope.InstallationID)
	if err := tx.queries.BindInstallation(ctx, installation); err != nil {
		return databaseError("could not bind secret installation", err)
	}
	if err := tx.queries.ShareTrustLock(ctx, installation); err != nil {
		return databaseError("could not lock installation trust", err)
	}
	orgID, planID := postgresID(scope.OrganizationID), postgresID(ports.ID(plan))
	var locked bool
	err := tx.raw.QueryRow(ctx, "SELECT true FROM change_plans WHERE org_id = $1 AND id = $2 FOR UPDATE", orgID, planID).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.APPROVAL001
	}
	if err != nil {
		return databaseError("could not lock the secret plan", err)
	}
	result, err := tx.raw.Exec(ctx, consumeSecretApprovalSQL,
		orgID, planID, postgresID(ports.ID(approval)), postgresID(ports.ID(stage)),
		postgresID(ports.ID(tx.session.PrincipalID())), postgresID(scope.InstallationID),
		postgresID(scope.ProjectID), postgresID(scope.EnvironmentID))
	if err != nil {
		return databaseError("could not consume the secret approval", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.APPROVAL001
	}
	return nil
}

const consumeSecretApprovalSQL = `
UPDATE approvals a SET phase = 'Consumed'
FROM change_plans p
JOIN organizations org ON org.id = p.org_id
JOIN installations i ON i.id = org.installation_id
JOIN staged_secret_values s ON s.org_id = p.org_id AND s.plan_id = p.id
WHERE a.org_id = $1 AND a.plan_id = $2 AND a.id = $3 AND s.id = $4 AND p.actor_id = $5 AND i.id = $6
  AND p.project_id IS NOT DISTINCT FROM $7::uuid AND p.environment_id IS NOT DISTINCT FROM $8::uuid
  AND p.org_id = a.org_id AND p.id = a.plan_id AND p.plan_digest = a.plan_digest
  AND p.actor_kind = 'human' AND p.phase = 'Ready' AND a.phase = 'Approved' AND a.mfa_challenge_id IS NOT NULL
  AND p.trust_generation = i.trust_generation AND p.base_policy_generation = org.policy_generation
  AND NOT (i.restore_locked OR i.upgrade_failed_locked)
  AND s.consumed_at IS NULL AND least(a.expires_at, p.expires_at, s.expires_at) > clock_timestamp()`
