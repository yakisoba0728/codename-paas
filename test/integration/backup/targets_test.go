//go:build integration && linux

package backup_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const restoreOrg = "00000000-0000-4000-8000-00000000000a"

func TestRecoveryTargetsExclusion(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	installBackupSchema(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	seedRecoveryTargets(t, ctx, admin)
	recoveryDSN := targetRoleDSN(t, ctx, admin, dsn, postgres.Recovery)
	t.Run("ProviderRecoveryCanOnlyDeactivate", func(t *testing.T) {
		assertRecoveryProviderDeactivation(t, ctx, recoveryDSN)
	})
	local := openTargetStore(t, ctx, recoveryDSN, postgres.Recovery)
	service, err := postgres.NewLocalRecoveryStore(local)
	must(t, err)
	must(t, service.LockImportedArchive(ctx, installation, 2))
	status, err := service.Status(ctx, installation)
	must(t, err)
	if status.Stage != recovery.AwaitingCheckpoint || len(status.Targets) != 0 {
		t.Fatal("a stale exclusion was restored in step one")
	}
	node := targetRef(t, "node/00000000-0000-4000-8000-000000000041")
	other := targetRef(t, "node/00000000-0000-4000-8000-000000000042")
	account := targetRef(t, "provider/00000000-0000-4000-8000-000000000043")
	revalidated := targetRef(t, "provider/00000000-0000-4000-8000-000000000044")
	requireError(t, service.Exclude(ctx, installation, node, "wrong stage"), recovery.ErrRestore)
	replayTargetInventory(t, ctx, admin, service)
	status, err = service.Status(ctx, installation)
	must(t, err)
	if status.Stage != recovery.AwaitingFence || len(status.Targets) != 4 ||
		!slices.ContainsFunc(status.Targets, func(s recovery.TargetStatus) bool {
			return s.Ref == account.Reference() && s.State == recovery.TargetPending
		}) {
		t.Fatalf("replayed recovery target inventory = %+v", status)
	}
	signerDSN := targetRoleDSN(t, ctx, admin, dsn, postgres.Signer)
	apiDSN := targetRoleDSN(t, ctx, admin, dsn, postgres.API)
	signer := openTargetStore(t, ctx, signerDSN, postgres.Signer)
	api := openTargetStore(t, ctx, apiDSN, postgres.API)
	worker := openTargetRole(t, ctx, admin, dsn, postgres.Worker)
	checkAdministratorRecovery(t, ctx, admin, api, service)
	checkNodeExclusion(t, ctx, admin, service, signer, api, node, other)
	checkProviderExclusion(t, ctx, admin, service, worker, api, account, revalidated)
	checkExclusionAudits(t, ctx, admin)
	checkExcludedTargetPolicies(t, ctx, signerDSN, apiDSN, node, account)
}

func installRecoveryTargetsSchema(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	for _, migration := range []string{"recovery_revocation_permissions", "recovery_execution_read", "recovery_targets", "recovery_provider_exclusion_fence", "recovery_provider_shutdown", "checkpoint_signing"} {
		applyRecoveryMigration(t, ctx, conn, migration)
	}
}

func targetRef(t *testing.T, ref string) recovery.TargetRef {
	t.Helper()
	parsed, err := recovery.ParseTargetRef("org/" + restoreOrg + "/" + ref)
	must(t, err)
	return parsed
}

func openTargetRole(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string, role postgres.Role) *postgres.Store {
	t.Helper()
	return openTargetStore(t, ctx, targetRoleDSN(t, ctx, admin, dsn, role), role)
}

func openTargetStore(t *testing.T, ctx context.Context, login string, role postgres.Role) *postgres.Store {
	t.Helper()
	var err error
	var store *postgres.Store
	if role == postgres.Worker {
		store, err = postgres.OpenWorker(ctx, login, installation, 2, time.Minute)
	} else {
		store, err = postgres.Open(ctx, login, role, 2)
	}
	must(t, err)
	t.Cleanup(store.Close)
	return store
}

func targetRoleDSN(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string, role postgres.Role) string {
	t.Helper()
	password := rand.Text()
	login := "fixture_" + string(role)
	_, err := admin.Exec(ctx, "CREATE ROLE "+login+" LOGIN NOINHERIT PASSWORD '"+password+"'; GRANT "+
		string(role)+" TO "+login+" WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE "+
		pgx.Identifier{admin.Config().Database}.Sanitize()+" TO "+login)
	must(t, err)
	target, err := url.Parse(dsn)
	must(t, err)
	target.User = url.UserPassword(login, password)
	return target.String()
}

func seedRecoveryTargets(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	_, err := admin.Exec(ctx, `
		INSERT INTO codename.servers (org_id,id,name,roles,network_provider)
			SELECT o.id,f.id::uuid,f.name,'{workload}','byo' FROM codename.organizations o
			CROSS JOIN (VALUES ('00000000-0000-4000-8000-000000000041','alpha'),
				('00000000-0000-4000-8000-000000000042','beta')) f(id,name) WHERE o.name='org-a';
		INSERT INTO codename.targets (org_id,id,runtime,server_id)
			SELECT org_id,id,'docker',id FROM codename.servers;
		INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
			enrollment_generation,trust_generation,approved_at)
			SELECT org_id,id,id,'{workload}',sha256(uuid_send(id)),sha256(uuid_send(id)),1,2,now() FROM codename.targets;
		INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode)
			SELECT id,'00000000-0000-4000-8000-000000000043','RESTORE_VENDOR','file' FROM codename.organizations WHERE name='org-a';
		INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose)
			SELECT org_id,id,id,1,'provider-cloudflare' FROM codename.secret_refs;
		INSERT INTO codename.provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id,scope_verified_at,active)
			SELECT v.org_id, ids.id::uuid, ids.name, 'cloudflare', ids.name, v.id, now(), true FROM codename.secret_versions v
            CROSS JOIN (VALUES ('00000000-0000-4000-8000-000000000043','restore-vendor'),
                              ('00000000-0000-4000-8000-000000000044','other-vendor')) ids(id,name);
		INSERT INTO codename.recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
			SELECT id,'restore','unlocked',2,2 FROM codename.installations;
		INSERT INTO codename.recovery_targets (installation_id,target_kind,org_id,target_id,excluded_at,exclusion_reason)
			SELECT i.id,'node',a.org_id,a.id,now()+interval '1 second','stale' FROM codename.installations i CROSS JOIN codename.agents a;
	`)
	must(t, err)
}

func replayTargetInventory(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore) {
	t.Helper()
	key, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(private)
	_, err = admin.Exec(ctx, `INSERT INTO codename.trust_keys
		(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES ($1,'target-fixture','recovery',2,$2,$3::timestamptz - interval '1 day',$3::timestamptz + interval '1 day')`,
		installation.String(), []byte(key), now)
	must(t, err)
	signed, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced, recovery.SubjectRef("installation/"+installation.String()), now,
		func(b []byte) ([]byte, error) { return ed25519.Sign(private, b), nil })
	must(t, err)
	must(t, service.Replay(ctx, installation, signed.Head, []recovery.Checkpoint{signed}, key))
	var active bool
	must(t, admin.QueryRow(ctx, "SELECT bool_or(active) FROM codename.provider_accounts").Scan(&active))
	if active {
		t.Fatal("a restored provider remained active")
	}
}

func checkAdministratorRecovery(t *testing.T, ctx context.Context, admin *pgx.Conn, api *postgres.Store, service *postgres.RecoveryStore) {
	t.Helper()
	account := work.ID{12}
	_, err := admin.Exec(ctx, `INSERT INTO codename.users (id,installation_id,account_name,password_phc,mfa_ciphertext)
		VALUES ($1,$2,'restore-admin','$argon2id$fixture','')`, account.String(), installation.String())
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.installation_owners (installation_id,org_id) VALUES ($1,$2)`, installation.String(), restoreOrg)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.memberships (org_id,user_id,role) VALUES ($1,$2,'admin')`, restoreOrg, account.String())
	must(t, err)
	identityKey := secretvalue.New(make([]byte, 32))
	defer identityKey.Destroy()
	backend, err := postgres.NewIdentityStore(api, installation, identityKey)
	must(t, err)
	create := func(generation work.Generation) error {
		started := time.Now().UTC().Truncate(time.Microsecond)
		return backend.InIdentityTx(ctx, installation, func(ctx context.Context, rows identity.Rows) error {
			return rows.InsertSession(ctx, identity.Session{HumanSession: ports.HumanSession{
				ID: work.ID{13}, Subject: ports.SubjectID(account), ExpiresAt: started.Add(time.Hour)},
				MAC: work.Digest{1}, CredentialGeneration: 1, TrustGeneration: generation,
				AuthenticatedAt: started, RecentMFAAt: started, LastSeenAt: started})
		})
	}
	requireError(t, create(2), errcode.AUTH001)
	setRecoveryStage(t, ctx, admin, recovery.AwaitingAdministrator)
	_, err = service.Continue(ctx, installation)
	requireError(t, err, recovery.ErrRestore)
	requireError(t, create(2), errcode.AUTH001)
	must(t, create(3))
	status, err := service.Continue(ctx, installation)
	must(t, err)
	if status.Stage != recovery.AwaitingNodes {
		t.Fatalf("after administrator: %+v", status)
	}
}

func setRecoveryStage(t *testing.T, ctx context.Context, admin *pgx.Conn, stage recovery.Stage) {
	t.Helper()
	_, err := admin.Exec(ctx, "UPDATE codename.installations SET trust_generation=3")
	must(t, err)
	_, err = admin.Exec(ctx, "UPDATE codename.recovery_states SET stage=$1,trust_generation=3,floor_generation=3", stage)
	must(t, err)
}

func checkNodeExclusion(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore, signer, api *postgres.Store,
	node, other recovery.TargetRef,
) {
	t.Helper()
	_, err := admin.Exec(ctx, "UPDATE codename.agents SET trust_generation=3 WHERE id=$1", other.ID.String())
	must(t, err)
	_, err = service.Continue(ctx, installation)
	requireError(t, err, recovery.ErrRestore)
	requireError(t, service.Exclude(ctx, installation, other, "already reapproved"), recovery.ErrRestore)
	absent := other
	absent.ID = work.ID{9}
	requireError(t, service.Exclude(ctx, installation, absent, "unknown"), recovery.ErrRestore)
	checkTargetGate(t, ctx, recovery.ReapproveNode, signer, api, node, true)
	must(t, service.Exclude(ctx, installation, node, "retired during restore"))
	must(t, service.Exclude(ctx, installation, node, "must not replace the original reason"))
	checkTargetGate(t, ctx, recovery.ReapproveNode, signer, api, node, false)
	var revoked bool
	must(t, admin.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM codename.agents WHERE id=$1", node.ID.String()).Scan(&revoked))
	if !revoked {
		t.Fatal("an excluded node kept its identity")
	}
	status, err := service.Continue(ctx, installation)
	must(t, err)
	if status.Stage != recovery.AwaitingProviders {
		t.Fatalf("after nodes: %+v", status)
	}
	requireError(t, service.Exclude(ctx, installation, node, "wrong stage"), recovery.ErrRestore)
}

func checkProviderExclusion(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore, worker, api *postgres.Store,
	account, revalidated recovery.TargetRef,
) {
	t.Helper()
	_, err := admin.Exec(ctx, "UPDATE codename.provider_accounts SET active=true WHERE id=$1", revalidated.ID.String())
	must(t, err)
	requireError(t, service.Exclude(ctx, installation, revalidated, "already revalidated"), recovery.ErrRestore)
	_, err = service.Continue(ctx, installation)
	requireError(t, err, recovery.ErrRestore)
	checkTargetGate(t, ctx, recovery.ReissueProvider, worker, api, account, true)
	must(t, service.Exclude(ctx, installation, account, "storage account inaccessible"))
	must(t, service.Exclude(ctx, installation, account, "duplicate request"))
	checkTargetGate(t, ctx, recovery.ReissueProvider, worker, api, account, false)
	var active bool
	must(t, admin.QueryRow(ctx, "SELECT active FROM codename.provider_accounts WHERE id=$1", account.ID.String()).Scan(&active))
	if active {
		t.Fatal("an excluded provider became active")
	}
	status, err := service.Continue(ctx, installation)
	must(t, err)
	if status.Stage != recovery.AwaitingUnlock {
		t.Fatalf("after providers: %+v", status)
	}
}

func checkTargetGate(t *testing.T, ctx context.Context, kind recovery.JobKind, executor, api *postgres.Store, ref recovery.TargetRef, allowed bool) {
	t.Helper()
	for _, role := range []*postgres.Store{api, executor} {
		job := recovery.Job{Kind: kind, Installation: installation, Generation: 3, Target: ref}
		ran := false
		err := role.WithRecoveryJob(ctx, job, func(context.Context) error { ran = true; return nil })
		if allowed {
			must(t, err)
		} else {
			requireError(t, err, recovery.ErrRestore)
		}
		if ran != allowed {
			t.Fatal("the requested target escaped its recovery gate")
		}
		job.Generation--
		requireError(t, role.WithRecoveryJob(ctx, job, func(context.Context) error {
			t.Fatal("a stale generation reached the recovery effect")
			return nil
		}), recovery.ErrRestore)
	}
}

func checkExclusionAudits(t *testing.T, ctx context.Context, admin *pgx.Conn) {
	t.Helper()
	var installs, orgs, advances int
	must(t, admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM codename.installation_audit WHERE action='restore.exclude' AND safe_fields->>'stage' IS NOT NULL),
		(SELECT count(*) FROM codename.audit_events WHERE action='restore.exclude' AND safe_fields->>'target' IS NOT NULL),
		(SELECT count(*) FROM codename.installation_audit WHERE action='restore.continue')`).Scan(&installs, &orgs, &advances))
	if installs != 2 || orgs != 2 || advances != 4 {
		t.Fatalf("restore audit rows: install=%d organization=%d advance=%d", installs, orgs, advances)
	}
}

func checkExcludedTargetPolicies(t *testing.T, ctx context.Context, signerDSN, apiDSN string, node, provider recovery.TargetRef) {
	t.Helper()
	for _, test := range []struct {
		name, dsn, role, statement string
		target                     recovery.TargetRef
		code                       string
	}{
		{"signer cannot reapprove an excluded agent", signerDSN, "codename_signer",
			"UPDATE codename.agents SET trust_generation=3 WHERE org_id=$1 AND id=$2", node, ""},
		{"signer cannot issue an excluded agent certificate", signerDSN, "codename_signer",
			`INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,
				certificate_chain_der,issued_at,expires_at) VALUES($1,$2,'\x42',3,1,'\x42',now(),now()+interval '1 day')`, node, "42501"},
		{"api cannot activate an excluded provider", apiDSN, "codename_api",
			"UPDATE codename.provider_accounts SET active=true WHERE org_id=$1 AND id=$2", provider, "42501"},
	} {
		t.Run(test.name, func(t *testing.T) {
			login, err := pgx.Connect(ctx, test.dsn)
			must(t, err)
			defer func() { _ = login.Close(ctx) }()
			tx, err := login.Begin(ctx)
			must(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, "SET LOCAL ROLE "+test.role)
			must(t, err)
			_, err = tx.Exec(ctx, `SELECT set_config('app.installation_id',$1,true),set_config('app.org_id',$2,true)`,
				installation.String(), test.target.Organization.String())
			must(t, err)
			result, err := tx.Exec(ctx, test.statement, test.target.Organization, test.target.ID)
			if test.code == "" {
				must(t, err)
				if result.RowsAffected() != 0 {
					t.Fatal("the excluded agent was changed")
				}
				return
			}
			var failure *pgconn.PgError
			if !errors.As(err, &failure) || failure.Code != test.code {
				t.Fatalf("expected SQLSTATE %s, got %v", test.code, err)
			}
		})
	}
}

func assertRecoveryProviderDeactivation(t *testing.T, ctx context.Context, login string) {
	t.Helper()
	conn, err := pgx.Connect(ctx, login)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_recovery")
	must(t, err)
	_, err = tx.Exec(ctx, "SELECT set_config('app.installation_id',$1,true),set_config('app.org_id',$2,true)",
		installation.String(), restoreOrg)
	must(t, err)
	const account = "00000000-0000-4000-8000-000000000043"
	const where = " WHERE org_id=$1 AND id=$2"
	const update = "UPDATE codename.provider_accounts SET "
	rows, err := tx.Exec(ctx, update+"active=false"+where, restoreOrg, account)
	must(t, err)
	if rows.RowsAffected() != 1 {
		t.Fatalf("deactivation affected %d rows", rows.RowsAffected())
	}
	for _, denied := range []string{update + "active=true", update + "name='denied'", "DELETE FROM codename.provider_accounts"} {
		savepoint, err := tx.Begin(ctx)
		must(t, err)
		_, err = savepoint.Exec(ctx, denied+where, restoreOrg, account)
		var databaseError *pgconn.PgError
		if !errors.As(err, &databaseError) || databaseError.Code != "42501" {
			t.Errorf("%s returned %v, want insufficient privilege", denied, err)
		}
		must(t, savepoint.Rollback(ctx))
	}
	var active bool
	must(t, tx.QueryRow(ctx, "SELECT active FROM codename.provider_accounts"+where, restoreOrg, account).Scan(&active))
	if active {
		t.Fatal("recovery role reactivated the provider")
	}
}
