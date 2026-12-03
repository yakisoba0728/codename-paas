package postgres

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// StageSecretValue binds the approved version metadata before sealing or writing.
func (store *Store) StageSecretValue(ctx context.Context, transaction ports.TenantTx, plan ports.PlanRef,
	seal func(ports.SecretStageIntent) (ports.SealedSecretStage, error),
) (ports.StagedValueRef, error) {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != store || store.role != API || seal == nil {
		return ports.StagedValueRef{}, errcode.AUTH002
	}
	binding, err := tx.lockSecretPlan(ctx, plan)
	if err != nil {
		return ports.StagedValueRef{}, err
	}
	intent, err := tx.stageIntent(ctx, plan, binding)
	if err != nil {
		return ports.StagedValueRef{}, err
	}
	data, err := seal(intent)
	if err != nil {
		if errors.Is(err, errcode.PLATFORM002) {
			return ports.StagedValueRef{}, errcode.PLATFORM002
		}
		return ports.StagedValueRef{}, errcode.SECRET001
	}
	defer clear(data.Payload.Data)
	if intent.Plan.Phase == "Applied" {
		scope := intent.Plan.Scope
		return intent.Stage, tx.checkStageMAC(ctx, postgresID(scope.OrganizationID), postgresID(ports.ID(plan)), postgresID(ports.ID(intent.Stage)), data.MAC, true)
	}
	if err := tx.insertStage(ctx, intent, data); err != nil {
		return ports.StagedValueRef{}, err
	}
	return intent.Stage, nil
}

func (tx *tenantTx) stageIntent(ctx context.Context, plan ports.PlanRef, binding SecretPromotionBinding) (ports.SecretStageIntent, error) {
	intent := ports.SecretStageIntent{Stage: binding.Stage, Version: binding.Version}
	scope := tx.session.scope.Ref()
	actor := tx.session.PrincipalID()
	intent.Plan = ports.ChangePlan{ID: plan, Scope: scope, Subject: actor}
	err := tx.raw.QueryRow(ctx, stageIntentSQL, postgresID(scope.OrganizationID), postgresID(ports.ID(plan)),
		postgresID(ports.ID(actor)), postgresID(scope.ProjectID), postgresID(scope.EnvironmentID), postgresID(scope.InstallationID)).
		Scan(&intent.Plan.ExpiresAt, &intent.Plan.Phase)
	if err != nil {
		return ports.SecretStageIntent{}, stageRowError(err)
	}
	if intent.Stage == (ports.StagedValueRef{}) || intent.Version.SecretID == (ports.ID{}) || intent.Version.VersionID == (ports.ID{}) {
		return ports.SecretStageIntent{}, errcode.SECRET001
	}
	return intent, nil
}

const stageIntentSQL = `
SELECT p.expires_at, p.phase::text FROM change_plans p
JOIN organizations o ON o.id = p.org_id
JOIN installations i ON i.id = o.installation_id
LEFT JOIN environments e ON (e.org_id, e.project_id, e.id) = (p.org_id, p.project_id, p.environment_id)
WHERE p.org_id = $1 AND p.id = $2 AND p.actor_id = $3
  AND p.project_id IS NOT DISTINCT FROM $4::uuid AND p.environment_id IS NOT DISTINCT FROM $5::uuid
  AND i.id = $6 AND NOT (i.restore_locked OR i.upgrade_failed_locked)
  AND p.actor_kind IN ('human', 'ai') AND p.trust_generation = i.trust_generation AND p.base_policy_generation = coalesce(e.policy_generation, o.policy_generation)
  AND (p.phase = 'Applied' OR (p.phase IN ('Planned','AwaitingApproval','Ready') AND p.expires_at > clock_timestamp()))`

func (tx *tenantTx) insertStage(ctx context.Context, intent ports.SecretStageIntent, data ports.SealedSecretStage) error {
	org, plan, stage := postgresID(intent.Plan.Scope.OrganizationID), postgresID(ports.ID(intent.Plan.ID)), postgresID(ports.ID(intent.Stage))
	result, err := tx.raw.Exec(ctx, insertStageSQL, org, plan, stage, data.Payload.KeyID, data.Payload.Data, data.MAC[:], intent.Plan.ExpiresAt)
	if err != nil {
		return stageRowError(err)
	}
	if result.RowsAffected() == 1 {
		return nil
	}
	return tx.checkStageMAC(ctx, org, plan, stage, data.MAC, false)
}

const insertStageSQL = `
INSERT INTO staged_secret_values (org_id, plan_id, id, key_id, ciphertext, request_mac, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (org_id, plan_id) DO NOTHING`

func (tx *tenantTx) checkStageMAC(ctx context.Context, org, plan, stage pgtype.UUID, mac ports.Digest, consumed bool) error {
	var repeat bool
	err := tx.raw.QueryRow(ctx, `SELECT request_mac = $4::bytea AND (consumed_at IS NOT NULL) = $5::bool AND ($5 OR expires_at > clock_timestamp())
FROM staged_secret_values WHERE org_id = $1 AND plan_id = $2 AND id = $3`, org, plan, stage, mac[:], consumed).Scan(&repeat)
	if err != nil {
		return stageRowError(err)
	}
	if !repeat {
		return errcode.SECRET001
	}
	return nil
}

func stageRowError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.SECRET001
	}
	return databaseError("could not persist the staged secret", err)
}
