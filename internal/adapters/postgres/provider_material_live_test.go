package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var providerMutationEvidence = flag.String("provider-mutation-evidence", "", "record the failed provider assertion")

func failProviderAssertion(t *testing.T, name, format string, args ...any) {
	t.Helper()
	if *providerMutationEvidence != "" {
		requireOK(t, os.WriteFile(*providerMutationEvidence, []byte(name), 0600))
	}
	t.Fatalf(format, args...)
}

func TestProviderMaterialAcceptanceUsesApprovedStep(t *testing.T) {
	_, api := openFixture(t, API)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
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
	var approvedExpiry time.Time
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
		err = tx.QueryRow(ctx, `SELECT count(*), min(m.expires_at) FROM tailnet_join_material m JOIN secret_payloads p
			ON p.org_id = m.org_id AND p.version_id = m.token_version_id WHERE m.operation_id = $1 AND m.claimed_at IS NULL`,
			postgresID(ports.ID(key.OperationID))).Scan(&rows, &approvedExpiry)
		requireOK(t, err)
		if rows != 1 {
			t.Fatalf("material rows = %d", rows)
		}
		return nil
	}))
	if window := time.Until(approvedExpiry); window < 9*time.Minute || window > 10*time.Minute {
		failProviderAssertion(t, "stored-expiry-unclamped", "persisted join expiry exceeds the provider lifetime: %s", window)
	}
}

func checkIssuedAttemptReplay(t *testing.T, ctx context.Context, worker *Store, step ports.ApprovedStepRef, binding ProviderMaterialBinding) ports.ApprovedStepRef {
	t.Helper()
	installation := scopeA.Ref().InstallationID
	if at := providerRetryAt("connector", time.Now(), ports.MaxConnectorAttempts); !at.IsZero() {
		failProviderAssertion(t, "DM3-db-connector-cap", "PostgreSQL continued connector retry after the cap: %s", at)
	}
	checkProviderApprovalWait(t, ctx, worker, step)
	checkLegacyProviderAttempt(t, ctx, worker, step)
	pid := idleBackend(t, ctx, worker)
	first, err := worker.BeginProviderMaterialAttempt(ctx, installation, step)
	requireOK(t, err)
	if first.AttemptStartedAt.IsZero() || first.Reissued {
		t.Fatal("provider attempt did not commit its start time")
	}
	checkProviderApprovalDisconnect(t, ctx, worker, step, pid, first)
	step.Fence, err = worker.AcquireProviderStep(ctx, step.Key)
	requireOK(t, err)
	checkDelayedProviderCommit(t, ctx, worker, step)
	step.Fence, err = worker.AcquireProviderStep(ctx, step.Key)
	requireOK(t, err)
	first, err = worker.BeginProviderMaterialAttempt(ctx, installation, step)
	requireOK(t, err)
	if first.Reissued {
		t.Fatal("a proven unsent attempt prevented safe replay")
	}
	_, err = first.CheckSend(ctx)
	requireOK(t, err)
	_, err = worker.BeginProviderMaterialAttempt(ctx, installation, step)
	var retry ports.ProviderMaterialRetry
	if !errors.As(err, &retry) || !retry.At.Equal(first.AttemptStartedAt.Add(11*time.Minute)) {
		failProviderAssertion(t, "tailnet-wait", "tailnet join retry ignored the provider lifetime: %v", err)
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

func checkLegacyProviderAttempt(t *testing.T, ctx context.Context, worker *Store, step ports.ApprovedStepRef) {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	key := step.Key
	setLegacy := func(mark bool) {
		_, err := admin.Exec(ctx, `UPDATE codename.operation_steps SET tailnet_issue_started_at=
			CASE WHEN $4 THEN clock_timestamp() ELSE NULL END WHERE org_id=$1 AND operation_id=$2 AND step_no=$3`,
			postgresID(key.OrganizationID), postgresID(ports.ID(key.OperationID)), key.Step, mark)
		requireOK(t, err)
	}
	setLegacy(true)
	_, err = worker.BeginProviderMaterialAttempt(ctx, scopeA.Ref().InstallationID, step)
	var retry ports.ProviderMaterialRetry
	if !errors.As(err, &retry) || retry.At.IsZero() {
		failProviderAssertion(t, "legacy-wait-disabled", "legacy provider attempt did not wait for expiry: %v", err)
	}
	setLegacy(false)
}

func checkProviderApprovalWait(t *testing.T, ctx context.Context, worker *Store, step ports.ApprovedStepRef) {
	t.Helper()
	_, signer := openFixture(t, Signer)
	conn, err := signer.pool.Acquire(ctx)
	requireOK(t, err)
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	requireOK(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	installation := scopeA.Ref().InstallationID
	_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('codename.trust:' || $1::uuid::text, 0))", postgresID(installation))
	requireOK(t, err)
	requireOK(t, sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)))
	_, err = tx.Exec(ctx, "UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed' WHERE id=$1", postgresID(installation))
	requireOK(t, err)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	defer func() {
		_ = tx.Rollback(ctx)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanup, "UPDATE codename.installations SET issuance_locked=false,issuance_lock_reason=NULL WHERE id=$1 AND issuance_lock_reason='cp-history-regressed'", postgresID(installation))
	}()

	approval := make(chan error, 1)
	go func() {
		_, err := worker.BeginProviderMaterialAttempt(ctx, installation, step)
		approval <- err
	}()
	wait, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		err := admin.QueryRow(wait, "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' AND mode='ShareLock' AND NOT granted)").Scan(&waiting)
		if err != nil {
			failProviderAssertion(t, "DM4-no-shared-trust-lock", "could not observe approval waiting for the trust lock: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-approval:
			failProviderAssertion(t, "DM4-no-shared-trust-lock", "approval finished before signer committed: %v", err)
		case <-tick.C:
		}
	}
	requireOK(t, tx.Commit(ctx))
	wantError(t, <-approval, errcode.SECRET001)
	var recorded bool
	requireOK(t, admin.QueryRow(ctx, `SELECT provider_attempt IS NOT NULL FROM codename.operation_steps
		WHERE org_id=$1 AND operation_id=$2 AND step_no=$3`, postgresID(step.Key.OrganizationID),
		postgresID(ports.ID(step.Key.OperationID)), step.Key.Step).Scan(&recorded))
	if recorded {
		t.Fatal("approval waiting at the lock recorded a provider attempt")
	}
}

type delayedProviderCommit struct {
	committed chan struct{}
	resume    chan struct{}
}

func (d *delayedProviderCommit) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if query.SQL == "commit" {
		return context.WithValue(ctx, d, true)
	}
	return ctx
}

func (d *delayedProviderCommit) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	if result.Err != nil || ctx.Value(d) == nil {
		return
	}
	select {
	case <-d.committed:
	default:
		close(d.committed)
	}
	<-d.resume
}

func checkDelayedProviderCommit(t *testing.T, ctx context.Context, worker *Store, step ports.ApprovedStepRef) {
	t.Helper()
	config := worker.pool.Config()
	tracer := &delayedProviderCommit{committed: make(chan struct{}), resume: make(chan struct{})}
	defer func() {
		select {
		case <-tracer.resume:
		default:
			close(tracer.resume)
		}
	}()
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	requireOK(t, err)
	t.Cleanup(pool.Close)
	delayed := *worker
	delayed.pool = pool
	type approvalResult struct {
		material ports.ApprovedProviderMaterial
		err      error
	}
	result := make(chan approvalResult, 1)
	go func() {
		approved, err := delayed.BeginProviderMaterialAttempt(ctx, scopeA.Ref().InstallationID, step)
		result <- approvalResult{approved, err}
	}()
	select {
	case <-tracer.committed:
	case got := <-result:
		t.Fatalf("approval finished without pausing COMMIT: %v", got.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	committed := time.Now()
	installation := scopeA.Ref().InstallationID
	_, signer := openFixture(t, Signer)
	requireOK(t, fixtureSignerIssuance(ctx, signer, installation, true))
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	defer clearFixtureHistoryLock(ctx, admin, installation)
	time.Sleep(time.Until(committed.Add(providerSendWindow + 50*time.Millisecond)))
	close(tracer.resume)
	got := <-result
	requireOK(t, got.err)
	var blocked ports.ProviderSendBlocked
	if _, err := got.material.CheckSend(ctx); !errors.As(err, &blocked) || blocked.PreviouslySent {
		failProviderAssertion(t, "DM2-deadline-300s", "late COMMIT allowed a send or lost the unsent result: %v", err)
	}
	requireUnsentProviderAttempt(t, ctx, admin, step)
}

func fixtureSignerIssuance(ctx context.Context, signer *Store, installation ports.ID, locked bool) error {
	return signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var available bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('codename.trust:' || $1::uuid::text, 0))`,
			postgresID(installation)).Scan(&available); err != nil {
			return err
		}
		if !available {
			return errors.New("approval retained the trust lock after commit")
		}
		if !locked {
			return nil
		}
		if err := sqlgen.New(tx).BindInstallation(ctx, postgresID(installation)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE installations SET issuance_locked=true, issuance_lock_reason='cp-history-regressed' WHERE id=$1`,
			postgresID(installation))
		return err
	})
}

func clearFixtureHistoryLock(ctx context.Context, admin *pgx.Conn, installation ports.ID) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_, _ = admin.Exec(cleanup, "UPDATE codename.installations SET issuance_locked=false,issuance_lock_reason=NULL WHERE id=$1", postgresID(installation))
}

func checkProviderApprovalDisconnect(t *testing.T, ctx context.Context, worker *Store,
	step ports.ApprovedStepRef, pid uint32, approval ports.ApprovedProviderMaterial,
) {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { _ = admin.Close(ctx) }()
	installation := scopeA.Ref().InstallationID
	var recorded time.Time
	var attempt uint32
	requireOK(t, admin.QueryRow(ctx, `SELECT provider_attempt_started_at, provider_attempt FROM codename.operation_steps
		WHERE org_id=$1 AND operation_id=$2 AND step_no=$3`, postgresID(step.Key.OrganizationID),
		postgresID(ports.ID(step.Key.OperationID)), step.Key.Step).Scan(&recorded, &attempt))
	if !recorded.Equal(approval.AttemptStartedAt) || attempt != step.Fence.Attempt {
		t.Fatal("the send approval returned before the attempt was durably recorded")
	}
	_, signer := openFixture(t, Signer)
	requireOK(t, fixtureSignerIssuance(ctx, signer, installation, false))
	var terminated bool
	requireOK(t, admin.QueryRow(ctx, "SELECT pg_terminate_backend($1, 1000)", pid).Scan(&terminated))
	if !terminated {
		t.Fatal("could not terminate the approving backend")
	}
	defer clearFixtureHistoryLock(ctx, admin, installation)
	requireOK(t, fixtureSignerIssuance(ctx, signer, installation, true))
	// Renew the pool so the probe can query PostgreSQL even though the approving session died.
	worker.pool.Reset()
	requireOK(t, worker.pool.Ping(ctx))
	_, err = worker.BeginProviderMaterialAttempt(ctx, installation, step)
	wantError(t, err, errcode.SECRET001)
	if approval.CheckSend == nil {
		t.Fatal("committed approval had no send guard")
	}
	var blocked ports.ProviderSendBlocked
	if _, err := approval.CheckSend(ctx); !errors.As(err, &blocked) || blocked.PreviouslySent {
		failProviderAssertion(t, "DM1-liveness-ignored", "disconnected approval permitted a send: %v", err)
	}
	requireUnsentProviderAttempt(t, ctx, admin, step)
}

func requireUnsentProviderAttempt(t *testing.T, ctx context.Context, admin *pgx.Conn, step ports.ApprovedStepRef) {
	t.Helper()
	var unsent bool
	requireOK(t, admin.QueryRow(ctx, `SELECT s.provider_attempt IS NULL AND EXISTS (
		SELECT FROM codename.domain_events e WHERE e.org_id=s.org_id AND e.event_type=$4 AND e.payload->>'operation'=$2::uuid::text AND e.payload->>'attempt'=$5::integer::text)
		FROM codename.operation_steps s WHERE s.org_id=$1 AND s.operation_id=$2 AND s.step_no=$3`,
		postgresID(step.Key.OrganizationID), postgresID(ports.ID(step.Key.OperationID)), step.Key.Step, providerUnsentType, step.Fence.Attempt).Scan(&unsent))
	if !unsent {
		t.Fatal("the disconnected send was not durably recorded as unsent")
	}
}

func TestProviderSendDeadline(t *testing.T) {
	approval := providerSendApproval{deadline: time.Now().Add(providerSendWindow)}
	check := approval.committed(nil)
	if remaining := time.Until(approval.deadline); remaining < 9*time.Second || remaining > 10*time.Second {
		t.Fatalf("approval deadline is %s", remaining)
	}
	approval.deadline = time.Now().Add(-time.Nanosecond)
	var blocked ports.ProviderSendBlocked
	if _, err := check(t.Context()); !errors.As(err, &blocked) || blocked.PreviouslySent {
		t.Fatalf("expired approval permitted a send: %v", err)
	}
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
