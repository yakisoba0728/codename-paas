package postgres

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ProviderMaterialBinding belongs to the server-generated portion of the immutable plan.
type ProviderMaterialBinding struct {
	Step       work.StepNumber        `json:"step"`
	Version    ports.SecretVersionRef `json:"version"`
	Account    ports.ID               `json:"account"`
	Target     ports.ID               `json:"target"`
	Generation work.Generation        `json:"generation"`
	Previous   ports.ID               `json:"previous"`
	ExpiresAt  time.Time              `json:"expiresAt"`
}

type ProviderIntake struct {
	Store        *Store
	Installation ports.ID
	ActiveKey    func(ports.SealedProviderMaterial) bool
}

var _ ports.ProviderMaterialIntake = ProviderIntake{}

func (i ProviderIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	key := step.Key
	if i.Store == nil || i.Store.role != API || step.Fence.Key != key || i.ActiveKey == nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	subject, err := model.NewSubject(ports.SubjectID(key.HolderID), model.SubjectSystem)
	if err != nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{
		InstallationID: i.Installation, OrganizationID: key.OrganizationID,
	})
	if err != nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	err = i.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		approved, err := tx.approvedMaterial(ctx, step, payload.Version)
		if err != nil {
			return err
		}
		payload.Version = approved.Version
		if !i.ActiveKey(payload) {
			return errcode.SECRET001
		}
		return tx.recordMaterial(ctx, key, approved, payload.Sealed)
	})
	if err != nil {
		return ports.SecretVersionRef{}, err
	}
	return payload.Version, nil
}

func (tx *tenantTx) approvedMaterial(ctx context.Context, step ports.ApprovedStepRef, version ports.SecretVersionRef) (ProviderMaterialBinding, error) {
	var binding ProviderMaterialBinding
	key, fence := step.Key, step.Fence
	install := postgresID(tx.session.scope.Ref().InstallationID)
	if err := tx.queries.BindInstallation(ctx, install); err != nil {
		return binding, databaseError("could not bind provider installation", err)
	}
	if err := tx.queries.ShareTrustLock(ctx, install); err != nil {
		return binding, databaseError("could not lock installation trust", err)
	}

	var action string
	var input []byte
	err := tx.raw.QueryRow(ctx, providerPlanSQL, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		install, signedStepGeneration(uint64(key.TrustGeneration))).Scan(&action, &input)
	if err != nil {
		return binding, materialRowError(err)
	}
	var live bool
	err = tx.raw.QueryRow(ctx, providerLeaseSQL, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), postgresID(key.HolderID), signedStepGeneration(uint64(fence.Token)),
		signedStepNumber(fence.Attempt), fence.ExpiresAt, fence.WorkDigest[:]).Scan(&live)
	if err != nil {
		return binding, materialRowError(err)
	}
	if !live || json.Unmarshal(input, &binding) != nil || !binding.matches(key, version, action) {
		return binding, errcode.SECRET001
	}
	return binding, nil
}

const providerPlanSQL = `
SELECT o.action, p.typed_input -> 'providerMaterial'
FROM operations o
JOIN change_plans p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)
JOIN organizations org ON org.id = o.org_id
JOIN installations i ON i.id = org.installation_id
WHERE o.org_id = $1 AND o.id = $2 AND i.id = $3
  AND o.trust_generation = $4 AND i.trust_generation = $4
  AND o.scope_kind = 'organization' AND o.authority = 'managed'
  AND o.action = p.action AND p.phase = 'Applied' AND o.policy_generation = org.policy_generation
  AND p.actor_kind = 'human' AND p.actor_id = o.actor_id
  AND EXISTS (SELECT FROM memberships m WHERE m.org_id = o.org_id AND m.user_id = o.actor_id AND m.revoked_at IS NULL)
  AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL AND o.phase NOT IN ('Held','Cancelling')
  AND NOT (i.restore_locked OR i.upgrade_failed_locked OR i.issuance_locked)
  AND p.typed_input ? 'providerMaterial'
FOR UPDATE OF o`

const providerLeaseSQL = `
SELECT EXISTS (
  SELECT FROM operation_steps
  WHERE org_id = $1 AND operation_id = $2 AND step_no = $3
    AND lease_holder = $4 AND lease_fence = $5 AND attempt = $6
    AND lease_expires_at = $7 AND lease_expires_at > clock_timestamp()
    AND completed_at IS NULL AND work_digest = $8 AND target_id IS NULL AND agent_id IS NULL
)`

func (b ProviderMaterialBinding) matches(key ports.StepKey, ref ports.SecretVersionRef, action string) bool {
	if (ref != (ports.SecretVersionRef{}) && ref != b.Version) || b.Step != key.Step || b.Account == (ports.ID{}) || b.Target == (ports.ID{}) ||
		b.Version.SecretID == (ports.ID{}) || b.Version.VersionID == (ports.ID{}) || b.Generation == 0 {
		return false
	}
	switch action {
	case "planTunnelConnect", "planTunnelRotate":
		return b.Generation <= 1<<63-1 && b.Version.Purpose == "connector"
	case "planServerAdd":
		return b.Generation <= 1<<63-1 && b.Version.Purpose == "tailnet-join"
	default:
		return false
	}
}

func (tx *tenantTx) recordMaterial(ctx context.Context, key ports.StepKey, b ProviderMaterialBinding, ciphertext ports.SealedValue) error {
	org, secret, version := postgresID(key.OrganizationID), postgresID(b.Version.SecretID), postgresID(b.Version.VersionID)
	ref, err := tx.raw.Exec(ctx, lockMaterialRefSQL, org, secret, b.ExpiresAt)
	if err != nil || ref.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	var exists bool
	if err := tx.raw.QueryRow(ctx, materialReplaySQL, org, secret, version, b.Version.Purpose).Scan(&exists); err != nil {
		return materialRowError(err)
	}
	if exists {
		return nil
	}
	payload := ports.StorageCiphertext{KeyID: hex.EncodeToString(ciphertext.KeyID[:]), Data: ciphertext.Ciphertext}
	if err := tx.insertMaterial(ctx, org, secret, version, b.Version.Purpose, payload); err != nil {
		return err
	}
	return tx.attachMaterial(ctx, key, b, org, version)
}

const lockMaterialRefSQL = `
UPDATE secret_refs SET generation = generation
WHERE org_id = $1 AND id = $2 AND platform_generated
    AND project_id IS NULL AND archived_at IS NULL AND NOT needs_review
    AND $3::timestamptz > clock_timestamp()`

const materialReplaySQL = `
SELECT EXISTS (
    SELECT FROM secret_versions
    WHERE org_id = $1 AND secret_id = $2 AND id = $3 AND purpose = $4 AND revoked_at IS NULL
)`

func (tx *tenantTx) insertMaterial(ctx context.Context, org, secret, version pgtype.UUID, purpose ports.SecretPurpose, payload ports.StorageCiphertext) error {
	_, err := tx.raw.Exec(ctx, `INSERT INTO secret_versions (org_id, secret_id, id, purpose, version_no)
SELECT $1, $2, $3, $4, coalesce(max(version_no), 0) + 1 FROM secret_versions WHERE org_id = $1 AND secret_id = $2`, org, secret, version, purpose)
	if err != nil {
		return databaseError("could not create issued secret version", err)
	}
	_, err = tx.raw.Exec(ctx, `INSERT INTO secret_payloads (org_id, version_id, purpose, key_id, ciphertext)
VALUES ($1, $2, $3, $4, $5)`, org, version, purpose, payload.KeyID, payload.Data)
	return databaseError("could not record issued ciphertext", err)
}

func (tx *tenantTx) attachMaterial(ctx context.Context, key ports.StepKey, b ProviderMaterialBinding, org, version pgtype.UUID) error {
	account, target := postgresID(b.Account), postgresID(b.Target)
	generation := signedStepGeneration(uint64(b.Generation))
	if b.Version.Purpose == "connector" {
		result, err := tx.raw.Exec(ctx, attachConnectorSQL, org, target, account, generation, version, postgresID(b.Previous))
		if err != nil || result.RowsAffected() != 1 {
			return materialWriteResult(err)
		}
		return nil
	}
	result, err := tx.raw.Exec(ctx, attachJoinSQL, org, target, account, postgresID(ports.ID(key.OperationID)), version, b.ExpiresAt, generation)
	if err != nil || result.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	return nil
}

const attachConnectorSQL = `
UPDATE tunnels SET connector_version_id = $5
WHERE org_id = $1 AND id = $2 AND account_id = $3 AND generation = $4
  AND connector_version_id IS NOT DISTINCT FROM $6::uuid AND phase IN ('Pending','Provisioning','Rotating')
  AND EXISTS (SELECT FROM provider_accounts WHERE org_id = $1 AND id = $3 AND provider_type = 'cloudflare' AND active)`

const attachJoinSQL = `
INSERT INTO tailnet_join_material (org_id, id, server_id, account_id, operation_id, token_version_id, expires_at)
SELECT $1, $5, $2, $3, $4, $5, $6
FROM servers s JOIN provider_accounts a ON a.org_id = s.org_id
WHERE s.org_id = $1 AND s.id = $2 AND s.generation = $7 AND s.network_provider = 'tailscale'
  AND s.decommissioned_at IS NULL AND a.id = $3 AND a.provider_type = 'tailscale' AND a.active`

func materialWriteResult(err error) error {
	if err == nil {
		return errcode.SECRET001
	}
	return databaseError("could not attach issued material", err)
}

func materialRowError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.SECRET001
	}
	return databaseError("could not read provider approval", err)
}
