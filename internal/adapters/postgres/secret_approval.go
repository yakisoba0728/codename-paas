package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

type SecretPromotionBinding struct {
	Stage   ports.StagedValueRef
	Version ports.SecretVersionRef
}

// ConsumeSecretApproval promotes the staged value inside the caller's apply transaction.
// The caller must propagate any later apply error so this change rolls back with it.
func (store *Store) ConsumeSecretApproval(ctx context.Context, transaction ports.TenantTx, plan ports.PlanRef, approval ports.ApprovedValueRef, stage ports.StagedValueRef, rewrap func(ports.ApprovedSecretStage) (ports.StorageCiphertext, error)) error {
	tx, ok := transaction.(*tenantTx)
	if !ok || tx.store != store || store.role != API || tx.session.scope.Subject().Kind() != model.SubjectHuman {
		return errcode.AUTH002
	}
	if rewrap == nil {
		return errcode.SECRET001
	}
	scope := tx.session.scope.Ref()
	binding, err := tx.lockSecretPlan(ctx, plan)
	if err != nil {
		return err
	}
	if binding.Stage != stage || binding.Version.SecretID == (ports.ID{}) || binding.Version.VersionID == (ports.ID{}) || binding.Version.Purpose == "" {
		return errcode.APPROVAL001
	}
	orgID, planID := postgresID(scope.OrganizationID), postgresID(ports.ID(plan))
	stageID := postgresID(ports.ID(stage))

	result, err := tx.raw.Exec(ctx, consumeSecretApprovalSQL,
		orgID, planID, postgresID(ports.ID(approval)), stageID,
		postgresID(ports.ID(tx.session.PrincipalID())), postgresID(scope.InstallationID),
		postgresID(scope.ProjectID), postgresID(scope.EnvironmentID))
	if err != nil {
		return databaseError("could not consume the secret approval", err)
	}
	if result.RowsAffected() != 1 {
		return errcode.APPROVAL001
	}
	return tx.promoteApprovedStage(ctx, plan, binding, rewrap)
}

func (tx *tenantTx) lockSecretPlan(ctx context.Context, plan ports.PlanRef) (SecretPromotionBinding, error) {
	var binding SecretPromotionBinding
	scope := tx.session.scope.Ref()
	installation := postgresID(scope.InstallationID)
	if err := tx.queries.BindInstallation(ctx, installation); err != nil {
		return binding, databaseError("could not bind secret installation", err)
	}
	if err := tx.queries.ShareTrustLock(ctx, installation); err != nil {
		return binding, databaseError("could not lock installation trust", err)
	}
	orgID, planID := postgresID(scope.OrganizationID), postgresID(ports.ID(plan))
	var input []byte
	err := tx.raw.QueryRow(ctx, `SELECT typed_input -> 'secretPromotion'
FROM change_plans WHERE org_id = $1 AND id = $2 FOR UPDATE`, orgID, planID).Scan(&input)
	if errors.Is(err, pgx.ErrNoRows) {
		return binding, errcode.APPROVAL001
	}
	if err != nil {
		return binding, databaseError("could not lock the secret plan", err)
	}
	if json.Unmarshal(input, &binding) != nil {
		return binding, errcode.APPROVAL001
	}
	_, err = tx.raw.Exec(ctx, "SELECT set_config('app.stage_plan_id', $1::uuid::text, true)", planID)
	return binding, databaseError("could not bind stage plan", err)
}

func (tx *tenantTx) promoteApprovedStage(ctx context.Context, plan ports.PlanRef, binding SecretPromotionBinding,
	rewrap func(ports.ApprovedSecretStage) (ports.StorageCiphertext, error),
) error {
	stage := ports.ApprovedSecretStage{
		Scope: tx.session.scope.Ref(), Owner: tx.session.PrincipalID(), Plan: plan, Stage: binding.Stage, Version: binding.Version,
	}
	org, planID, stageID := postgresID(stage.Scope.OrganizationID), postgresID(ports.ID(plan)), postgresID(ports.ID(binding.Stage))
	err := tx.raw.QueryRow(ctx, readStageSQL, org, planID, stageID).Scan(&stage.ExpiresAt, &stage.Payload.KeyID, &stage.Payload.Data)
	if err != nil {
		return materialRowError(err)
	}
	payload, err := rewrap(stage)
	if err != nil {
		return errcode.SECRET001
	}
	if err := tx.writePromotedVersion(ctx, stage, org, payload); err != nil {
		return err
	}
	result, err := tx.raw.Exec(ctx, clearStageSQL, org, planID, stageID)
	if err != nil || result.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	return nil
}

func (tx *tenantTx) writePromotedVersion(ctx context.Context, stage ports.ApprovedSecretStage, org pgtype.UUID, payload ports.StorageCiphertext) error {
	secret := postgresID(stage.Version.SecretID)
	result, err := tx.raw.Exec(ctx, lockScopedSecretSQL, org, secret, postgresID(stage.Scope.ProjectID), postgresID(stage.Scope.EnvironmentID))
	if err != nil || result.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	return tx.insertMaterial(ctx, org, secret, postgresID(stage.Version.VersionID), stage.Version.Purpose, payload)
}

const lockScopedSecretSQL = `
UPDATE secret_refs SET generation = generation
WHERE org_id = $1 AND id = $2 AND NOT platform_generated AND archived_at IS NULL AND NOT needs_review
  AND project_id IS NOT DISTINCT FROM $3::uuid AND environment_id IS NOT DISTINCT FROM $4::uuid`

const readStageSQL = `
SELECT expires_at, key_id, ciphertext FROM staged_secret_values
WHERE org_id = $1 AND plan_id = $2 AND id = $3 AND consumed_at IS NULL AND expires_at > clock_timestamp()
FOR UPDATE`

const clearStageSQL = `
UPDATE staged_secret_values SET consumed_at = now(), key_id = NULL, ciphertext = NULL
WHERE org_id = $1 AND plan_id = $2 AND id = $3 AND consumed_at IS NULL AND expires_at > clock_timestamp()`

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
