package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/recovery"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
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
	attempt    uint32
	startedAt  time.Time
	fenced     bool
	recovery   bool
}

type ProviderIntake struct {
	Store        *Store
	Installation ports.ID
	ActiveKey    func(ports.SealedProviderMaterial) bool
}

var _ ports.ProviderMaterialIntake = ProviderIntake{}

func (i ProviderIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, payload ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	if i.Store == nil || i.Store.role != API || i.ActiveKey == nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	scope, err := providerMaterialScope(i.Installation, step)
	if err != nil {
		return ports.SecretVersionRef{}, errcode.SECRET001
	}
	err = i.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		approved, err := tx.approvedMaterial(ctx, step, true)
		if err != nil {
			return err
		}
		if payload.Version != approved.Version || (approved.fenced && approved.attempt != step.Fence.Attempt) {
			return errcode.SECRET001
		}
		if approved.Version.Purpose == "tailnet-join" && approved.attempt == step.Fence.Attempt {
			if limit := approved.startedAt.Add(10 * time.Minute); limit.Before(approved.ExpiresAt) {
				approved.ExpiresAt = limit
			}
		}
		return tx.recordMaterial(ctx, step.Key, approved, payload, i.ActiveKey)
	})
	if err != nil {
		return ports.SecretVersionRef{}, err
	}
	return payload.Version, nil
}

func (store *Store) ReadProviderMaterialApproval(ctx context.Context, installation ports.ID, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
	return store.readProviderMaterial(ctx, installation, step, false)
}

// BeginProviderMaterialAttempt commits evidence before returning permission for the provider call.
func (store *Store) BeginProviderMaterialAttempt(ctx context.Context, installation ports.ID, step ports.ApprovedStepRef) (ports.ApprovedProviderMaterial, error) {
	return store.readProviderMaterial(ctx, installation, step, true)
}

func (store *Store) readProviderMaterial(ctx context.Context, installation ports.ID, step ports.ApprovedStepRef, begin bool) (ports.ApprovedProviderMaterial, error) {
	if store.role != Worker {
		return ports.ApprovedProviderMaterial{}, errcode.SECRET001
	}
	scope, err := providerMaterialScope(installation, step)
	if err != nil {
		return ports.ApprovedProviderMaterial{}, err
	}
	var result ports.ApprovedProviderMaterial
	var send providerSendApproval
	var recovering bool
	mode := ports.ReadOnly
	if begin {
		mode = ports.ReadWrite
	}
	err = store.InTenantTx(ctx, scope, mode, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx)
		binding, err := tx.approvedMaterial(ctx, step, begin)
		if err != nil {
			return err
		}
		result = ports.ApprovedProviderMaterial{
			Scope: scope.Ref(), Step: step, Version: binding.Version, Account: ports.ProviderAccountRef(binding.Account),
			Target: binding.Target, Previous: binding.Previous, ExpiresAt: binding.ExpiresAt,
		}
		err = tx.raw.QueryRow(ctx, materialReplaySQL, tx.org(), postgresID(binding.Version.SecretID),
			postgresID(binding.Version.VersionID), binding.Version.Purpose).Scan(&result.Recorded)
		if err != nil {
			return materialRowError(err)
		}
		if !begin || result.Recorded {
			result.AttemptStartedAt = binding.startedAt
			return nil
		}
		recovering = binding.recovery
		if err := tx.beginMaterialAttempt(ctx, &result, recovering); err != nil {
			return err
		}
		return send.bind(ctx, tx.raw, installation, step.Key.OrganizationID, binding.Account)
	})
	if err != nil {
		return ports.ApprovedProviderMaterial{}, err
	}
	if begin && !result.Recorded {
		result.CheckSend = store.materialSendCheck(send.committed(store), scope, result, recovering)
	}
	return result, nil
}

func (store *Store) materialSendCheck(check ports.ProviderSendCheck, scope ports.TenantScope,
	material ports.ApprovedProviderMaterial, recovering bool,
) ports.ProviderSendCheck {
	return func(ctx context.Context) (time.Time, error) {
		deadline, err := check(ctx)
		var blocked ports.ProviderSendBlocked
		if !errors.As(err, &blocked) || blocked.PreviouslySent {
			return deadline, err
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackBudget)
		defer cancel()
		if err := store.closeUnsentMaterialAttempt(cleanup, scope, material, recovering); err != nil {
			return time.Time{}, ports.ProviderSendBlocked{PreviouslySent: true}
		}
		return time.Time{}, blocked
	}
}

func providerMaterialScope(installation ports.ID, step ports.ApprovedStepRef) (ports.TenantScope, error) {
	key := step.Key
	subject, err := model.NewSubject(ports.SubjectID(key.HolderID), model.SubjectSystem)
	if err != nil || step.Fence.Key != key {
		return ports.TenantScope{}, errcode.SECRET001
	}
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{
		InstallationID: installation, OrganizationID: key.OrganizationID,
	})
	if err != nil {
		return ports.TenantScope{}, errcode.SECRET001
	}
	return scope, nil
}

func (tx *tenantTx) approvedMaterial(ctx context.Context, step ports.ApprovedStepRef, lockOperation bool) (ProviderMaterialBinding, error) {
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
	query := providerPlanSQL
	if lockOperation {
		query += " FOR UPDATE OF o"
	}
	err := tx.raw.QueryRow(ctx, query, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		install, signedStepGeneration(uint64(key.TrustGeneration))).Scan(&action, &input, &binding.fenced)
	if err != nil {
		return binding, materialRowError(err)
	}
	var started pgtype.Timestamptz
	var startedAttempt pgtype.Int4
	err = tx.raw.QueryRow(ctx, providerLeaseSQL, postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)),
		signedStepNumber(uint32(key.Step)), postgresID(key.HolderID), signedStepGeneration(uint64(fence.Token)),
		signedStepNumber(fence.Attempt), fence.ExpiresAt, fence.WorkDigest[:]).Scan(&started, &startedAttempt)
	if err != nil {
		return binding, materialRowError(err)
	}
	if json.Unmarshal(input, &binding) != nil || !binding.matches(key, action) {
		return binding, errcode.SECRET001
	}
	if started.Valid && startedAttempt.Valid {
		binding.attempt = unsignedStepNumber(startedAttempt.Int32)
		binding.startedAt = started.Time
		if binding.fenced && binding.Version.Purpose == "tailnet-join" {
			binding.ExpiresAt = started.Time.Add(10 * time.Minute)
		}
	}
	if tx.store.role == API {
		ref := recovery.TargetRef{Kind: recovery.ProviderTarget, Organization: key.OrganizationID, ID: binding.Account}
		if err := lockRecoveryTarget(ctx, tx.raw, install.Bytes, ref); err != nil {
			return binding, err
		}
	}
	if err := checkProviderNotRevoked(ctx, tx.raw, install.Bytes, key.OrganizationID, binding.Account); err != nil {
		return binding, err
	}
	if action == string(recovery.ReissueProvider) {
		binding.recovery = true
		job := recoveryProviderJob(install.Bytes, key.TrustGeneration, key.OrganizationID, binding.Account)
		if err := checkRecoveryJob(ctx, tx.raw, job); err != nil {
			return binding, errors.Join(errcode.SECRET001, err)
		}
	}
	return binding, nil
}

const providerPlanSQL = `
SELECT o.action, coalesce(w.material,tw.material,p.typed_input -> 'providerMaterial'),
       w.material IS NOT NULL OR tw.material IS NOT NULL
FROM operations o
JOIN change_plans p ON (p.org_id, p.id, p.plan_digest) = (o.org_id, o.plan_id, o.plan_digest)
LEFT JOIN provider_tunnel_work w ON (w.org_id,w.operation_id)=(o.org_id,o.id)
LEFT JOIN provider_tailnet_work tw ON (tw.org_id,tw.operation_id)=(o.org_id,o.id)
JOIN organizations org ON org.id = o.org_id
JOIN installations i ON i.id = org.installation_id
WHERE o.org_id = $1 AND o.id = $2 AND i.id = $3
  AND o.trust_generation = $4 AND i.trust_generation = $4
  AND o.scope_kind = 'organization' AND o.authority = 'managed'
  AND o.action = p.action AND p.phase = 'Applied' AND o.policy_generation = org.policy_generation
  AND p.actor_id=o.actor_id
  AND ((p.actor_kind='human' AND EXISTS (SELECT FROM memberships m
        WHERE (m.org_id,m.user_id)=(o.org_id,o.actor_id) AND m.revoked_at IS NULL))
      OR (w.operation_id IS NOT NULL AND p.actor_kind='ai' AND NOT org.ai_write_disabled AND EXISTS (
        SELECT FROM api_tokens t JOIN memberships m ON (m.org_id,m.user_id)=(t.org_id,t.issued_by)
        WHERE (t.org_id,t.id)=(o.org_id,o.actor_id) AND t.kind='ai' AND t.revoked_at IS NULL
            AND t.expires_at>clock_timestamp() AND t.trust_generation=o.trust_generation AND m.revoked_at IS NULL
            AND 'providers:write'=ANY(t.scope_names) AND 'routes'=ANY(t.toolsets))))
  AND o.finished_at IS NULL AND o.cancel_requested_at IS NULL AND o.phase NOT IN ('Held','Cancelling')
  AND NOT i.upgrade_failed_locked
  AND ((o.action='recovery-provider-reissue' AND (i.restore_locked OR i.issuance_lock_reason='cp-history-regressed'))
    OR (o.action<>'recovery-provider-reissue' AND NOT (i.restore_locked OR i.issuance_locked)
      AND NOT EXISTS (SELECT FROM recovery_states recovery WHERE recovery.stage<>'unlocked')))
  AND (w.material IS NOT NULL OR tw.material IS NOT NULL OR p.typed_input ? 'providerMaterial')`

const providerLeaseSQL = `
SELECT provider_attempt_started_at,provider_attempt
FROM operation_steps
WHERE org_id = $1 AND operation_id = $2 AND step_no = $3
  AND lease_holder = $4 AND lease_fence = $5 AND attempt = $6
  AND lease_expires_at = $7 AND lease_expires_at > clock_timestamp()
  AND completed_at IS NULL AND work_digest = $8 AND target_id IS NULL AND agent_id IS NULL`

func (b ProviderMaterialBinding) matches(key ports.StepKey, action string) bool {
	if b.Step != key.Step || b.Account == (ports.ID{}) || b.Target == (ports.ID{}) ||
		b.Version.SecretID == (ports.ID{}) || b.Version.VersionID == (ports.ID{}) || b.Generation == 0 {
		return false
	}
	switch action {
	case "planTunnelConnect", "planTunnelRotate":
		return b.Generation <= 1<<63-1 && b.Version.Purpose == "connector"
	case "planServerAdd":
		return b.Generation <= 1<<63-1 && b.Version.Purpose == "tailnet-join"
	case string(recovery.ReissueProvider):
		return b.Generation <= 1<<63-1 && (b.Version.Purpose == "connector" || b.Version.Purpose == "tailnet-join")
	default:
		return false
	}
}

func (tx *tenantTx) recordMaterial(ctx context.Context, key ports.StepKey, b ProviderMaterialBinding,
	material ports.SealedProviderMaterial, activeKey func(ports.SealedProviderMaterial) bool,
) error {
	ciphertext := material.Sealed
	org, secret, version := postgresID(key.OrganizationID), postgresID(b.Version.SecretID), postgresID(b.Version.VersionID)
	ref, err := tx.raw.Exec(ctx, lockMaterialRefSQL, org, secret, b.ExpiresAt)
	if err != nil || ref.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	digest := sha256.New()
	_, _ = digest.Write(ciphertext.KeyID[:])
	_, _ = digest.Write(ciphertext.Ciphertext)
	fingerprint := digest.Sum(nil)
	var committed []byte
	err = tx.raw.QueryRow(ctx, materialDigestSQL, org, secret, version, b.Version.Purpose).Scan(&committed)
	if err == nil {
		if !bytes.Equal(committed, fingerprint) {
			return ports.ProviderMaterialConflict{}
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return materialRowError(err)
	}
	if !activeKey(material) {
		return errcode.SECRET001
	}
	payload := ports.StorageCiphertext{KeyID: hex.EncodeToString(ciphertext.KeyID[:]), Data: ciphertext.Ciphertext}
	if err := tx.insertMaterial(ctx, org, secret, version, b.Version.Purpose, payload, fingerprint); err != nil {
		return err
	}
	if b.recovery {
		var locked ports.ID
		err := tx.raw.QueryRow(ctx, `SELECT id FROM provider_accounts WHERE org_id=$1 AND id=$2 FOR UPDATE`, org, postgresID(b.Account)).Scan(&locked)
		if err != nil {
			return materialWriteResult(err)
		}
	}
	if err := tx.attachMaterial(ctx, key, b, org, version); err != nil {
		return err
	}
	if b.recovery {
		return tx.activateRecoveredProvider(ctx, key, b)
	}
	return nil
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

const materialDigestSQL = `
SELECT provider_ciphertext_digest FROM secret_versions
WHERE org_id = $1 AND secret_id = $2 AND id = $3 AND purpose = $4 AND revoked_at IS NULL`

func (tx *tenantTx) insertMaterial(ctx context.Context, org, secret, version pgtype.UUID,
	purpose ports.SecretPurpose, payload ports.StorageCiphertext, fingerprint []byte,
) error {
	_, err := tx.raw.Exec(ctx, `INSERT INTO secret_versions (org_id, secret_id, id, purpose, version_no, provider_ciphertext_digest)
SELECT $1, $2, $3, $4, coalesce(max(version_no), 0) + 1, $5 FROM secret_versions WHERE org_id = $1 AND secret_id = $2`,
		org, secret, version, purpose, fingerprint)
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
		result, err := tx.raw.Exec(ctx, attachConnectorSQL, org, target, account, generation, version, postgresID(b.Previous), b.recovery)
		if err != nil || result.RowsAffected() != 1 {
			return materialWriteResult(err)
		}
		return nil
	}
	result, err := tx.raw.Exec(ctx, attachJoinSQL, org, target, account, postgresID(ports.ID(key.OperationID)), version, b.ExpiresAt, generation, b.recovery)
	if err != nil || result.RowsAffected() != 1 {
		return materialWriteResult(err)
	}
	return nil
}

const attachConnectorSQL = `
UPDATE tunnels SET connector_version_id = $5
WHERE org_id = $1 AND id = $2 AND account_id = $3 AND generation = $4
  AND connector_version_id IS NOT DISTINCT FROM $6::uuid
  AND (phase IN ('Pending','Provisioning','Rotating') OR ($7 AND phase IN ('Connected','Disconnected')))
  AND EXISTS (SELECT FROM provider_accounts WHERE org_id = $1 AND id = $3 AND provider_type = 'cloudflare' AND (active OR $7))`

const attachJoinSQL = `
INSERT INTO tailnet_join_material (org_id, id, server_id, account_id, operation_id, token_version_id, expires_at)
SELECT $1, $5, $2, $3, $4, $5, $6
FROM servers s JOIN provider_accounts a ON a.org_id = s.org_id
WHERE s.org_id = $1 AND s.id = $2 AND s.generation = $7 AND s.network_provider = 'tailscale'
  AND s.decommissioned_at IS NULL AND a.id = $3 AND a.provider_type = 'tailscale'
  AND (a.active OR ($8 AND s.provider_account_id=a.id))`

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

func (i ProviderIntake) FinalizeTunnel(ctx context.Context, organization ports.ID, operation model.OperationID) error {
	if i.Store == nil || i.Store.role != API || operation == (model.OperationID{}) {
		return errcode.SECRET001
	}
	principal, err := model.NewSubject(model.SubjectID(i.Installation), model.SubjectSystem)
	if err != nil {
		return err
	}
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization,
		model.ScopeRef{InstallationID: i.Installation, OrganizationID: organization})
	if err != nil {
		return err
	}
	return i.Store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		db := tx.(*tenantTx)
		if err := db.queries.RevokePriorTunnelCredential(ctx, sqlgen.RevokePriorTunnelCredentialParams{
			OrgID: db.org(), OperationID: postgresID(work.ID(operation)),
		}); err != nil {
			return databaseError("could not revoke prior tunnel credential", err)
		}
		_, err := db.queries.FinalizeDeletedTunnel(ctx, sqlgen.FinalizeDeletedTunnelParams{
			OrgID: db.org(), OperationID: postgresID(work.ID(operation)),
		})
		return databaseError("could not finalize deleted tunnel", err)
	})
}

func (tx *tenantTx) activateRecoveredProvider(ctx context.Context, key ports.StepKey, binding ProviderMaterialBinding) error {
	_, err := tx.raw.Exec(ctx, `UPDATE provider_accounts a SET active=true,scope_verified_at=clock_timestamp()
		FROM recovery_targets target
		WHERE a.org_id=$1 AND a.id=$2 AND (target.org_id,target.target_id)=(a.org_id,a.id)
		AND target.installation_id=$3 AND target.target_kind='provider' AND target.excluded_at IS NULL
		AND NOT EXISTS (SELECT FROM tunnels t WHERE t.org_id=a.org_id AND t.account_id=a.id
			AND t.phase IN ('Connected','Disconnected','Rotating','Provisioning') AND NOT EXISTS (
				SELECT FROM secret_versions v WHERE v.org_id=t.org_id AND v.id=t.connector_version_id
				AND v.created_at>=target.marked_at AND v.revoked_at IS NULL))
		AND NOT EXISTS (SELECT FROM servers s WHERE s.org_id=a.org_id AND s.provider_account_id=a.id
			AND s.network_provider='tailscale' AND s.decommissioned_at IS NULL AND NOT EXISTS (
				SELECT FROM operations o JOIN change_plans p ON (o.org_id,o.plan_id,o.plan_digest)=(p.org_id,p.id,p.plan_digest)
				JOIN secret_versions v ON v.org_id=o.org_id AND v.id::text=p.typed_input#>>'{providerMaterial,version,VersionID}'
				WHERE o.org_id=s.org_id AND o.trust_generation=$4 AND o.action='recovery-provider-reissue'
				AND p.typed_input#>>'{providerMaterial,target}'=s.id::text
				AND p.typed_input#>>'{providerMaterial,account}'=a.id::text
				AND v.purpose='tailnet-join' AND v.revoked_at IS NULL))`, postgresID(key.OrganizationID), postgresID(binding.Account),
		postgresID(tx.session.scope.Ref().InstallationID), key.TrustGeneration)
	return databaseError("could not activate the fully revalidated provider", err)
}
