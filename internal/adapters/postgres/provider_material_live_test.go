package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var providerWaitEvidence = flag.String("provider-wait-evidence", "", "write evidence when a mutated provider wait is rejected")

func TestProviderMaterialAcceptanceUsesApprovedStep(t *testing.T) {
	ctx, api := openFixture(t, API)
	_, worker := openWorkFixture(t)
	_, recovery := openFixture(t, Recovery)
	setFixtureIssuance(t, ctx, recovery, false)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		setFixtureIssuance(t, cleanup, recovery, true)
	})

	notice := ports.DispatchNotice{
		DispatchRef: ports.DispatchRef{OrganizationID: scopeA.Ref().OrganizationID},
		OperationID: ports.OperationID(materialTestID(1)), TrustGeneration: 1, Step: 2,
	}
	key := fixtureStepKey(notice)
	binding := ProviderMaterialBinding{
		Step: key.Step, Account: materialTestID(4), Target: materialTestID(5), Generation: 1,
		Version:   ports.SecretVersionRef{SecretID: materialTestID(6), VersionID: materialTestID(7), Purpose: "tailnet-join"},
		ExpiresAt: time.Now().Add(25 * time.Minute),
	}
	seedProviderMaterial(t, ctx, api, key, binding)
	digest := ports.Digest{1}
	requireOK(t, worker.EnsureStep(ctx, key, digest, ports.ID{}, ports.ID{}))
	fence, err := worker.Acquire(ctx, key)
	requireOK(t, err)

	step := ports.ApprovedStepRef{Key: key, Fence: fence}
	approved, err := worker.ReadProviderMaterialApproval(ctx, scopeA.Ref().InstallationID, step)
	requireOK(t, err)
	if approved.Version != binding.Version || approved.Step != step || approved.Target != binding.Target ||
		approved.Account != ports.ProviderAccountRef(binding.Account) || approved.Recorded {
		t.Fatal("worker did not resolve the immutable provider material input")
	}
	step = checkIssuedAttemptReplay(t, ctx, worker, step, binding)
	payload := ports.SealedProviderMaterial{Version: approved.Version, Sealed: ports.SealedValue{
		KeyID: ports.Digest{2}, Ciphertext: make([]byte, 40),
	}}
	check := func(m ports.SealedProviderMaterial) bool {
		return m.Version == binding.Version && m.Sealed.KeyID == (ports.Digest{2})
	}
	intake := ProviderIntake{Store: api, Installation: scopeA.Ref().InstallationID, ActiveKey: check}
	badStep := step
	badStep.Fence.Token++
	_, err = worker.ReadProviderMaterialApproval(ctx, scopeA.Ref().InstallationID, badStep)
	wantError(t, err, errcode.SECRET001)
	_, err = intake.AcceptIssued(ctx, badStep, payload)
	wantError(t, err, errcode.SECRET001)
	wrongVersion := payload
	wrongVersion.Version.VersionID = materialTestID(99)
	_, err = intake.AcceptIssued(ctx, step, wrongVersion)
	wantError(t, err, errcode.SECRET001)
	wrongVersion.Version = ports.SecretVersionRef{}
	_, err = intake.AcceptIssued(ctx, step, wrongVersion)
	wantError(t, err, errcode.SECRET001)
	workerIntake := ProviderIntake{Store: worker, Installation: intake.Installation, ActiveKey: check}
	_, err = workerIntake.AcceptIssued(ctx, step, payload)
	wantError(t, err, errcode.SECRET001)

	for range 2 {
		got, err := intake.AcceptIssued(ctx, step, payload)
		requireOK(t, err)
		if got != binding.Version {
			t.Fatalf("provider material version = %v", got)
		}
	}
	approved, err = worker.ReadProviderMaterialApproval(ctx, scopeA.Ref().InstallationID, step)
	requireOK(t, err)
	if !approved.Recorded || approved.Version != binding.Version {
		t.Fatal("worker cannot resume from the committed version")
	}
	resealed := payload
	resealed.Sealed.Ciphertext = make([]byte, len(payload.Sealed.Ciphertext))
	resealed.Sealed.Ciphertext[0] = 1
	if _, err := intake.AcceptIssued(ctx, step, resealed); !errors.Is(err, ports.ProviderMaterialConflict{}) {
		t.Fatalf("different ciphertext for the same approved version: %v", err)
	}
	_, err = intake.AcceptIssued(ctx, step, payload)
	requireOK(t, err)
	requireOK(t, worker.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		metadata, err := transaction.Secrets().SecretVersion(ctx, binding.Version.VersionID)
		requireOK(t, err)
		if metadata != binding.Version {
			t.Fatalf("secret metadata = %v", metadata)
		}
		_, err = transaction.Secrets().SecretVersion(ctx, materialTestID(99))
		wantError(t, err, ErrNotFound)
		tx := transaction.(*tenantTx).raw
		var rows int
		err = tx.QueryRow(ctx, `SELECT count(*) FROM tailnet_join_material m JOIN secret_payloads p
			ON p.org_id = m.org_id AND p.version_id = m.token_version_id WHERE m.operation_id = $1 AND m.claimed_at IS NULL`,
			postgresID(ports.ID(key.OperationID))).Scan(&rows)
		requireOK(t, err)
		if rows != 1 {
			t.Fatalf("material rows = %d", rows)
		}
		return nil
	}))
}

func checkIssuedAttemptReplay(t *testing.T, ctx context.Context, worker *Store, step ports.ApprovedStepRef, binding ProviderMaterialBinding) ports.ApprovedStepRef {
	t.Helper()
	installation := scopeA.Ref().InstallationID
	first, err := worker.BeginProviderMaterialAttempt(ctx, installation, step)
	requireOK(t, err)
	if first.AttemptStartedAt.IsZero() || first.Reissued {
		t.Fatal("provider attempt did not commit its start time")
	}
	_, err = worker.BeginProviderMaterialAttempt(ctx, installation, step)
	var retry ports.ProviderMaterialRetry
	if !errors.As(err, &retry) || !retry.At.Equal(first.AttemptStartedAt.Add(11*time.Minute)) {
		if *providerWaitEvidence != "" {
			requireOK(t, os.WriteFile(*providerWaitEvidence, []byte("tailnet wait assertion failed\n"), 0600))
		}
		t.Fatalf("tailnet join retry ignored the provider lifetime: %v", err)
	}
	requireOK(t, worker.HoldProviderRetry(ctx, step.Fence, retry))
	_, err = worker.AcquireProviderStep(ctx, step.Key)
	if !errors.As(err, &retry) {
		t.Fatalf("provider step resumed during the hold: %v", err)
	}
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	_, err = admin.Exec(ctx, `UPDATE codename.domain_events SET occurred_at=occurred_at-interval '12 minutes'
		WHERE event_type=$1 AND payload->>'version'=$2`, providerAttemptType, binding.Version.VersionID.String())
	requireOK(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.operations SET retry_at=retry_at-interval '12 minutes' WHERE id=$1`, postgresID(ports.ID(step.Key.OperationID)))
	requireOK(t, err)
	step.Fence, err = worker.AcquireProviderStep(ctx, step.Key)
	requireOK(t, err)
	reissued, err := worker.BeginProviderMaterialAttempt(ctx, installation, step)
	requireOK(t, err)
	if !reissued.Reissued || reissued.Version != binding.Version || !reissued.AttemptStartedAt.After(first.AttemptStartedAt) {
		t.Fatal("the resumed provider attempt switched versions or failed to record its own start")
	}
	return step
}

func materialTestID(last byte) ports.ID {
	return ports.ID{0: 0xf1, 6: 0x40, 8: 0x80, 15: last}
}

func setFixtureIssuance(t *testing.T, ctx context.Context, store *Store, locked bool) {
	t.Helper()
	requireOK(t, store.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		id := postgresID(scopeA.Ref().InstallationID)
		if _, err := tx.Exec(ctx, "SELECT set_config('app.installation_id',$1::uuid::text,true)", id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE installations SET issuance_locked=$1 WHERE id=$2", locked, id)
		return err
	}))
}

func seedProviderMaterial(t *testing.T, ctx context.Context, store *Store, key ports.StepKey, binding ProviderMaterialBinding) {
	t.Helper()
	input, err := json.Marshal(map[string]ProviderMaterialBinding{"providerMaterial": binding})
	requireOK(t, err)
	requireOK(t, store.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		tx := transaction.(*tenantTx).raw
		org, actor := postgresID(key.OrganizationID), mustID(subjectA)
		plan, credential, credentialVersion := postgresID(materialTestID(2)), postgresID(materialTestID(8)), postgresID(materialTestID(9))
		for _, query := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode,platform_generated) VALUES ($1,$2,'TAILNET_JOIN','file',true),($1,$3,'TAILNET_OAUTH','file',false)", []any{org, postgresID(binding.Version.SecretID), credential}},
			{"INSERT INTO secret_versions (org_id,id,secret_id,version_no,purpose) VALUES ($1,$2,$3,1,'provider-tailscale')", []any{org, credentialVersion, credential}},
			{`INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id,active,scope_verified_at)
				VALUES ($1,$2,'r5-tailnet','tailscale','r5-tailnet.test',$3,true,now())`, []any{org, postgresID(binding.Account), credentialVersion}},
			{"INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES ($1,$2,'r5-join','{workload}','tailscale')", []any{org, postgresID(binding.Target)}},
			{`INSERT INTO change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
				typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
				SELECT $1,$2,$3,'human','planServerAdd','organization',$1,d,d,d,$4,'[]',1,1,1,'sensitive','instant',1,'Applied',now()+interval '10 minutes'
				FROM (SELECT sha256('r5-provider-material'::bytea) AS d) digest`, []any{org, plan, actor, input}},
			{`INSERT INTO operations (org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,
				authority,authority_ref,trust_generation,policy_generation)
				VALUES ($1,$2,$3,sha256('r5-provider-material'::bytea),$4,'organization',$1,'planServerAdd','organization','managed',$4,1,1)`,
				[]any{org, postgresID(ports.ID(key.OperationID)), plan, actor}},
		} {
			if _, err := tx.Exec(ctx, query.sql, query.args...); err != nil {
				return err
			}
		}
		return nil
	}))
}
