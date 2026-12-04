//go:build integration

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type checkpointRecoveryEffects struct{ recovery.Effects }

func TestPostgresCheckpointSignerApprovals(t *testing.T) {
	ctx, dsn, container := testkit.PostgresContainer(t)
	db := connect(t, ctx, dsn)
	dsns := provision(t, ctx, db, dsn)
	migrateFixture(t, ctx, dsns["migrator"])
	checkRegistry(t, ctx, db)
	supply := startSupplyFixture(t, ctx, db, dsns, nil)
	f := &imageBinding{supplyFixture: supply, project: supply.project, environment: supply.environment}
	installation := f.installation
	_, root, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	t.Cleanup(func() { clear(root) })
	cli := installCheckpointBinary(t, ctx, container, dsns, installation, root)
	cli.init(t, ctx)
	cli.init(t, ctx)
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, postgres.DefaultLeaseTTL)
	require(t, err)
	defer worker.Close()
	base, err := worker.ReadCheckpointHead(ctx, installation)
	require(t, err)
	if base.Sequence != 1 {
		t.Fatalf("expected one delegation after initialization retry, got %d entries", base.Sequence)
	}

	account, person := seedCheckpointApprovalSubjects(t, ctx, db, f)
	var credential work.ID
	require(t, db.QueryRow(ctx, `SELECT credential_version_id FROM codename.provider_accounts WHERE (org_id,id)=($1,$2)`,
		f.org, account).Scan(&credential))
	connectPath := f.orgPath + "/provider-accounts/connect/plan"
	connect := server.ProviderAccountPlan{Name: "retiring-provider", BaseGeneration: 1, Spec: server.ProviderAccountSpec{
		Type: "cloudflare", AccountId: fakeCFAccount, CredentialRef: server.UID(credential),
	}}
	priorConnect := f.planned(t, connectPath, connect)
	newProvider := connect
	newProvider.Name, newProvider.BaseGeneration = "provider-created-after-backup", 0
	createProvider := f.planned(t, connectPath, newProvider)
	newAccount := work.ID(createProvider.Spec.SubjectRef.Uid)
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": "retiring-user", "password": f.password}, 200, nil)
	_, _, node := seedRevocableNode(t, f, true)
	restore := cloneCheckpointSnapshot(t, ctx, cli, dsn, dsns["recovery"])
	f.applied(t, createProvider, f.applyStepUp(t, createProvider))
	cli.runServer(t, ctx, "0:0", "/tmp/codename-server", "checkpoint", "key", "rotate", "--recovery-key", "/tmp/cn-root-seed")
	rotated, err := worker.ReadCheckpointHead(ctx, installation)
	require(t, err)
	providerPath := f.orgPath + "/provider-accounts/" + account.String() + "/revoke/plan"
	userPath := f.orgPath + "/users/" + person.String() + "/delete/plan"
	body := server.RevocationSourcePlan{Reason: "retire fixture identity"}
	for _, path := range []string{providerPath, f.orgPath + "/provider-accounts/" + newAccount.String() + "/revoke/plan", userPath} {
		plan := f.planned(t, path, body)
		if !stepUpRequired(plan) {
			t.Fatal("destructive plan lacks step-up obligation")
		}
		attemptInlinePlan(t, f, plan, 403, "E-AUTH-003")
		op := f.applied(t, plan, f.applyStepUp(t, plan))
		if op.Status == nil || op.Status.Phase != "Succeeded" {
			t.Fatal("approval did not commit synchronously")
		}
		var denied server.Problem
		f.callHeaders(t, false, "POST", path, f.bearer, body, newPlanKey(), 409, &denied)
		if denied.Code != "E-RES-002" {
			t.Fatalf("unexpected repeat planning error %s", denied.Code)
		}
	}
	t.Run("ProviderReconnect", func(t *testing.T) {
		var denied server.Problem
		f.callHeaders(t, false, "POST", connectPath, f.bearer, connect, newPlanKey(), 409, &denied)
		if denied.Code != "E-RES-002" {
			t.Fatalf("reconnect planning returned %s", denied.Code)
		}
	})
	t.Run("OutstandingProviderReconnect", func(t *testing.T) {
		attemptInlinePlan(t, f, priorConnect, 409, "E-PLAN-003")
	})
	var unchangedProvider bool
	require(t, db.QueryRow(ctx, `SELECT generation=1 AND credential_version_id=$3 AND NOT active
		AND NOT EXISTS (SELECT FROM codename.operations WHERE org_id=$1 AND plan_id=$4)
		FROM codename.provider_accounts WHERE (org_id,id)=($1,$2)`, f.org, account, credential, priorConnect.Metadata.Uid).Scan(&unchangedProvider))
	if !unchangedProvider {
		t.Fatal("a denied reconnect changed the account or created an operation")
	}
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": "retiring-user", "password": f.password}, 401, nil)
	assertCheckpointUserCannotReactivate(t, ctx, db, installation, person)
	if err := worker.CheckProviderNotRevoked(ctx, installation, f.org, account); !errors.Is(err, errcode.SECRET001) {
		t.Fatalf("worker provider credential check returned %v", err)
	}
	plan := f.planned(t, f.orgPath+"/agents/"+node.String()+"/revoke/plan",
		server.AgentRevokePlan{Reason: "retire fixture agent", Compromised: true, BaseGeneration: 1})
	f.applied(t, plan, f.applyStepUp(t, plan))

	t.Run("MissingApprovalEvidence", func(t *testing.T) {
		execute(t, ctx, db, `CREATE POLICY checkpoint_test_hide_mfa ON codename.mfa_consumptions
			AS RESTRICTIVE FOR SELECT TO codename_signer USING (false)`)
		t.Cleanup(func() { execute(t, ctx, db, "DROP POLICY checkpoint_test_hide_mfa ON codename.mfa_consumptions") })
		if output := cli.record(t, ctx); !strings.Contains(output, "checkpoint revocation recording incomplete") {
			t.Fatal("signer accepted a revocation without visible MFA evidence")
		}
		head, err := worker.ReadCheckpointHead(ctx, installation)
		require(t, err)
		if head != rotated {
			t.Fatal("missing MFA evidence changed the checkpoint chain")
		}
		assertCheckpointSignerProgress(t, ctx, db, installation, false)
	})

	// A failed transaction must not publish a partial batch or move its cursor.
	execute(t, ctx, db, `CREATE POLICY checkpoint_test_block ON codename.recovery_checkpoint_entries AS RESTRICTIVE
		FOR INSERT TO codename_signer WITH CHECK (event_kind<>'account-deleted')`)
	if output := cli.record(t, ctx); !strings.Contains(output, "checkpoint revocation recording incomplete") {
		t.Fatal("failed checkpoint write did not report an incomplete recording cycle")
	}
	unchanged, err := worker.ReadCheckpointHead(ctx, installation)
	require(t, err)
	if unchanged != rotated {
		t.Fatal("failed checkpoint write left a partial chain")
	}
	assertCheckpointSignerProgress(t, ctx, db, installation, false)
	execute(t, ctx, db, "DROP POLICY checkpoint_test_block ON codename.recovery_checkpoint_entries")
	if output := cli.record(t, ctx); strings.Contains(output, "checkpoint revocation recording incomplete") {
		t.Fatal("checkpoint recorder did not recover")
	}
	assertCheckpointSignerProgress(t, ctx, db, installation, true)
	if output := cli.record(t, ctx); strings.Contains(output, "checkpoint revocation recording incomplete") {
		t.Fatal("checkpoint recorder failed on a restart without pending work")
	}
	batch := cli.export(t, ctx)
	expect := []recovery.EventKind{recovery.CheckpointKeyDelegated, recovery.CheckpointKeyDelegated, recovery.ProviderRevoked, recovery.ProviderRevoked, recovery.AccountDisabled,
		recovery.AccountDeleted, recovery.CertificateRevoked, recovery.CertificateRevoked}
	if len(batch) != len(expect) {
		t.Fatalf("unexpected checkpoint chain length %d", len(batch))
	}
	for i, want := range expect {
		if batch[i].Kind != want {
			t.Fatalf("checkpoint %d was %s, want %s", i+1, batch[i].Kind, want)
		}
	}
	require(t, recovery.VerifyChain(installation, recovery.Head{}, batch[len(expect)-1].Head,
		batch, root.Public().(ed25519.PublicKey)))
	restore.reapply(t, ctx, installation, root.Public().(ed25519.PublicKey), base, batch[1:])
	restore.assertReapplied(t, ctx, f.org, account, person, node)
	t.Run("ReplayedProviderWithoutAccount", func(t *testing.T) {
		restore.assertProviderCannotReconnect(t, ctx, dsns["api"], f, newAccount, newProvider)
	})
	assertCheckpointUserCannotReactivate(t, ctx, restore.db, installation, person)
	cli.fenceRestoredCheckpoint(t, ctx, restore, batch)
}

func assertCheckpointSignerProgress(t *testing.T, ctx context.Context, db *pgx.Conn, installation work.ID, completed bool) {
	t.Helper()
	var cursor, lastSource int64
	require(t, db.QueryRow(ctx, `SELECT
		COALESCE((SELECT sequence FROM codename.checkpoint_signer_progress WHERE installation_id=$1), 0),
		COALESCE((SELECT max(sequence) FROM codename.checkpoint_revocation_sources WHERE installation_id=$1), 0)`,
		installation).Scan(&cursor, &lastSource))
	var want int64
	if completed {
		want = lastSource
	}
	if lastSource == 0 || cursor != want {
		t.Fatalf("checkpoint signer progress = %d, want %d (last source %d)", cursor, want, lastSource)
	}
}

func (s checkpointSnapshot) assertProviderCannotReconnect(t *testing.T, ctx context.Context, apiDSN string,
	f *imageBinding, account work.ID, input server.ProviderAccountPlan,
) {
	t.Helper()
	var tombstoneOnly bool
	require(t, s.db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.provider_account_revocations
		WHERE (installation_id,org_id,account_id)=($1,$2,$3) AND replay_sequence IS NOT NULL)
		AND NOT EXISTS (SELECT FROM codename.provider_accounts WHERE (org_id,id)=($2,$3))`,
		f.installation, f.org, account).Scan(&tombstoneOnly))
	if !tombstoneOnly {
		t.Fatal("the restored database does not contain a standalone provider revocation")
	}
	dsn, err := url.Parse(apiDSN)
	require(t, err)
	dsn.Path = "/" + s.db.Config().Database
	api, err := postgres.Open(ctx, dsn.String(), postgres.API, 2)
	require(t, err)
	defer api.Close()
	key := secretvalue.New(make([]byte, 32))
	defer key.Destroy()
	identity, err := postgres.NewIdentityStore(api, f.installation, key)
	require(t, err)
	edge := postgres.EdgeConfiguration{Plans: postgres.NewPlanStore(identity, nil)}
	principal, err := model.NewSubject(model.SubjectID(f.subject), model.SubjectHuman)
	require(t, err)
	scope, err := model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{
		InstallationID: f.installation, OrganizationID: f.org,
	})
	require(t, err)
	raw, err := json.Marshal(input)
	require(t, err)
	resource := ports.ScopedResource{Scope: scope.Ref(), Resource: work.ResourceRef{ID: account}}
	for _, tc := range []struct {
		name string
		code errcode.Code
	}{{"Plan", errcode.RES002}, {"Apply", errcode.PLAN003}} {
		t.Run(tc.name, func(t *testing.T) {
			err := api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
				if tc.name == "Apply" {
					rows, err := edge.Plans.InTenant(tx)
					if err != nil {
						return err
					}
					if err := rows.LockOrganizationForApply(ctx); err != nil {
						return err
					}
				}
				_, err := edge.Evaluate(ctx, tx, "planProviderAccountConnect", resource, raw)
				return err
			})
			if !errors.Is(err, tc.code) {
				t.Fatalf("reconnect without a provider row returned %v, want %v", err, tc.code)
			}
		})
	}
}

func assertCheckpointUserCannotReactivate(t *testing.T, ctx context.Context, db *pgx.Conn, installation, user work.ID) {
	t.Helper()
	for _, role := range []string{"codename_api", "codename_recovery"} {
		tx, err := db.Begin(ctx)
		require(t, err)
		_, err = tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{role}.Sanitize())
		require(t, err)
		_, err = tx.Exec(ctx, `SELECT set_config('app.installation_id',$1,true),set_config('app.subject_id',$2,true)`,
			installation.String(), user.String())
		require(t, err)
		result, err := tx.Exec(ctx, `UPDATE codename.users SET disabled_at=NULL WHERE (installation_id,id)=($1,$2)`, installation, user)
		if err == nil {
			require(t, tx.Commit(ctx))
			if result.RowsAffected() != 0 {
				t.Fatalf("%s reactivated a deleted account", role)
			}
		} else {
			require(t, tx.Rollback(ctx))
			var denied *pgconn.PgError
			if !errors.As(err, &denied) || denied.Code != "42501" {
				t.Fatalf("%s reactivation returned %v, want an RLS denial", role, err)
			}
		}
	}
}

func seedCheckpointApprovalSubjects(t *testing.T, ctx context.Context, db *pgx.Conn, f *imageBinding) (work.ID, work.ID) {
	t.Helper()
	person, secret, version, provider := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	execCheckpointFixture(t, ctx, db, `INSERT INTO codename.users(id,installation_id,account_name,password_phc,mfa_ciphertext)
		SELECT $1, installation_id, 'retiring-user', password_phc, ''
		FROM codename.users WHERE installation_id=$2 AND account_name=$3`, person.String(), f.installation.String(), apiAccount)
	execCheckpointFixture(t, ctx, db, `INSERT INTO codename.memberships(org_id,user_id,role) VALUES ($1,$2,'admin')`, f.org.String(), person.String())
	execCheckpointFixture(t, ctx, db, `INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'PROVIDER_TOKEN','file')`,
		f.org.String(), secret.String())
	execCheckpointFixture(t, ctx, db, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose)
		VALUES ($1,$2,$3,1,'provider-cloudflare')`, f.org.String(), secret.String(), version.String())
	execCheckpointFixture(t, ctx, db, `INSERT INTO codename.provider_accounts(org_id,id,name,provider_type,provider_account_id,credential_version_id,active,scope_verified_at)
		VALUES ($1,$2,'retiring-provider','cloudflare',$3,$4,true,now())`, f.org.String(), provider.String(), fakeCFAccount, version.String())
	return provider, person
}

func execCheckpointFixture(t *testing.T, ctx context.Context, db *pgx.Conn, query string, args ...any) {
	t.Helper()
	_, err := db.Exec(ctx, query, args...)
	require(t, err)
}

func requireCheckpointPG(t *testing.T, err error) {
	t.Helper()
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		t.Fatalf("%v: SQLSTATE %s %s", err, pg.Code, pg.Message)
	}
	require(t, err)
}

type checkpointBinary struct {
	node        testcontainers.Container
	environment []string
	recipient   string
	coverage    string
}

func installCheckpointBinary(t *testing.T, ctx context.Context, node testcontainers.Container,
	dsns map[string]string, installation work.ID, root ed25519.PrivateKey,
) checkpointBinary {
	t.Helper()
	identity, err := age.GenerateHybridIdentity()
	require(t, err)
	binary := buildServer(t, ctx, "../../..", t.TempDir())
	require(t, node.CopyFileToContainer(ctx, binary, "/tmp/codename-server", 0o555))
	cli := checkpointBinary{node: node, recipient: identity.Recipient().String(), environment: []string{
		"CODENAME_INSTALLATION_ID=" + installation.String(),
		"CODENAME_RECOVERY_DATABASE_DSN_FILE=/tmp/cn-recovery-dsn",
		"CODENAME_DATABASE_DSN_FILE=/tmp/cn-signer-dsn",
	}}
	cli.run(t, ctx, "0:0", "groupadd", "--gid", "23001", "codename-signer")
	cli.run(t, ctx, "0:0", "useradd", "--uid", "23001", "--gid", "23001", "codename-signer")
	if os.Getenv("CN_TEST_API_COVERDIR") != "" {
		fixture := setupCommandFixture{ctx: ctx, node: node, dir: "/tmp"}
		fixture.enableCoverage(t)
		cli.coverage = fixture.path("covdata")
		cli.run(t, ctx, "0:0", "chown", "23001:23001", cli.coverage)
		cli.environment = append(cli.environment, "GOCOVERDIR="+cli.coverage)
	}
	cli.run(t, ctx, "0:0", "mkdir", "-m", "0755", "/etc/codename")
	for _, role := range []string{"recovery", "signer"} {
		dsn, err := url.Parse(dsns[role])
		require(t, err)
		dsn.Host = "127.0.0.1:5432"
		path := "/tmp/cn-" + role + "-dsn"
		require(t, node.CopyToContainer(ctx, []byte(dsn.String()), path, 0o400))
		if role == "signer" {
			cli.run(t, ctx, "0:0", "chown", "23001:23001", path)
		}
	}
	seed := root.Seed()
	defer clear(seed)
	require(t, node.CopyToContainer(ctx, seed, "/tmp/cn-root-seed", 0o400))
	return cli
}

func (c checkpointBinary) init(t *testing.T, ctx context.Context) {
	t.Helper()
	c.runServer(t, ctx, "0:0", "/tmp/codename-server", "checkpoint", "key", "init",
		"--recovery-key", "/tmp/cn-root-seed", "--backup-recipient", c.recipient)
}

func (c checkpointBinary) record(t *testing.T, ctx context.Context) string {
	t.Helper()
	return c.runServer(t, ctx, "23001:23001", "timeout", "--preserve-status", "3s", "/tmp/codename-server", "--role", "signer")
}

func (c checkpointBinary) export(t *testing.T, ctx context.Context) []recovery.Checkpoint {
	t.Helper()
	output := c.runServer(t, ctx, "0:0", "/tmp/codename-server", "checkpoint", "export")
	decoder := json.NewDecoder(strings.NewReader(output))
	var entries []recovery.Checkpoint
	for decoder.More() {
		var entry recovery.Checkpoint
		require(t, decoder.Decode(&entry))
		entries = append(entries, entry)
	}
	return entries
}

func (c checkpointBinary) runServer(t *testing.T, ctx context.Context, user string, args ...string) string {
	t.Helper()
	if c.coverage == "" {
		return c.run(t, ctx, user, args...)
	}
	count := func() int {
		files := c.run(t, ctx, "0:0", "ls", "-1", c.coverage)
		return strings.Count(files, "covcounters.")
	}
	before := count()
	output := c.run(t, ctx, user, args...)
	if count() <= before {
		t.Fatal("checkpoint release entry point did not write a coverage counter")
	}
	return output
}

func (c checkpointBinary) run(t *testing.T, ctx context.Context, user string, args ...string) string {
	t.Helper()
	status, stream, err := c.node.Exec(ctx, args, tcexec.WithUser(user), tcexec.WithEnv(c.environment), tcexec.Multiplexed())
	require(t, err)
	output, err := io.ReadAll(io.LimitReader(stream, 64<<10))
	require(t, err)
	if status != 0 {
		t.Fatalf("checkpoint release entry point failed (%d): %s", status, output)
	}
	return string(output)
}

type checkpointSnapshot struct {
	db       *pgx.Conn
	recovery string
}

func cloneCheckpointSnapshot(t *testing.T, ctx context.Context, cli checkpointBinary, adminDSN, recoveryDSN string) checkpointSnapshot {
	t.Helper()
	cli.run(t, ctx, "postgres", "pg_dump", "--format=custom", "--file=/tmp/cn-before-denials.dump", "codename_test")
	cli.run(t, ctx, "postgres", "createdb", "cn_before_denials")
	cli.run(t, ctx, "postgres", "pg_restore", "--exit-on-error", "--dbname=cn_before_denials", "/tmp/cn-before-denials.dump")
	admin, err := url.Parse(adminDSN)
	require(t, err)
	admin.Path = "/cn_before_denials"
	recovery, err := url.Parse(recoveryDSN)
	require(t, err)
	recovery.Path = admin.Path
	db := connect(t, ctx, admin.String())
	return checkpointSnapshot{db, recovery.String()}
}

func (s checkpointSnapshot) reapply(t *testing.T, ctx context.Context, installation work.ID, root ed25519.PublicKey,
	base recovery.Head, suffix []recovery.Checkpoint,
) {
	t.Helper()
	role, err := postgres.Open(ctx, s.recovery, postgres.Recovery, 2)
	require(t, err)
	defer role.Close()
	persist, err := postgres.NewRecoveryStore(role, func(pgx.Tx) recovery.Effects { return checkpointRecoveryEffects{} })
	require(t, err)
	requireCheckpointPG(t, persist.LockRestored(ctx, recovery.History{
		Installation: installation, Generation: base.Generation, Checkpoint: base,
	}, base.Generation))
	requireCheckpointPG(t, persist.Replay(ctx, installation, suffix[len(suffix)-1].Head, suffix, root))
}

func (s checkpointSnapshot) assertReapplied(t *testing.T, ctx context.Context, org, account, person, node work.ID) {
	t.Helper()
	var effective bool
	requireCheckpointPG(t, s.db.QueryRow(ctx, `SELECT
		EXISTS (SELECT FROM codename.provider_account_revocations WHERE org_id=$1 AND account_id=$2 AND replay_sequence IS NOT NULL)
		AND EXISTS (SELECT FROM codename.provider_accounts WHERE org_id=$1 AND id=$2 AND NOT active)
		AND EXISTS (SELECT FROM codename.user_account_deletions WHERE user_id=$3 AND replay_sequence IS NOT NULL)
		AND EXISTS (SELECT FROM codename.users WHERE id=$3 AND disabled_at IS NOT NULL)
		AND EXISTS (SELECT FROM codename.agents WHERE org_id=$1 AND id=$4 AND revoked_at IS NOT NULL)
		AND EXISTS (SELECT FROM codename.agent_certificates WHERE org_id=$1 AND agent_id=$4 AND revoked_at IS NOT NULL)
		AND EXISTS (SELECT FROM codename.recovery_checkpoint_entries WHERE sequence=2 AND event_kind='checkpoint-key-delegated')
		AND NOT EXISTS (SELECT FROM codename.checkpoint_revocation_sources)`,
		org, account, person, node).Scan(&effective))
	if !effective {
		t.Fatal("replay did not restore the permanent denials without generating new source rows")
	}
}

func (c checkpointBinary) fenceRestoredCheckpoint(t *testing.T, ctx context.Context,
	snapshot checkpointSnapshot, previous []recovery.Checkpoint,
) {
	t.Helper()
	dsn, err := url.Parse(snapshot.recovery)
	require(t, err)
	dsn.Host = "127.0.0.1:5432"
	require(t, c.node.CopyToContainer(ctx, []byte(dsn.String()), "/tmp/cn-recovery-dsn", 0o400))
	require(t, c.node.CopyToContainer(ctx, []byte(c.recipient), "/etc/codename/checkpoint-keys/restore-recipient", 0o400))

	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	defer clear(caPrivate)
	at := time.Now()
	ca := x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &ca, &ca, caPublic, caPrivate)
	require(t, err)
	require(t, c.node.CopyToContainer(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "/tmp/cn-node-ca", 0o400))
	newWorkKey, newWorkPrivate, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	clear(newWorkPrivate)
	require(t, c.node.CopyToContainer(ctx, newWorkKey, "/tmp/cn-work-public", 0o400))
	c.runServer(t, ctx, "0:0", "/tmp/codename-server", "restore", "continue", "--previous-cp-stopped",
		"--recovery-key", "/tmp/cn-root-seed", "--node-ca", "/tmp/cn-node-ca", "--work-key", "/tmp/cn-work-public")

	entries := c.export(t, ctx)
	if len(entries) != len(previous)+2 {
		t.Fatalf("recovery fence appended %d checkpoint entries, want 2", len(entries)-len(previous))
	}
	advanced, delegated := entries[len(previous)], entries[len(previous)+1]
	if advanced.Kind != recovery.TrustAdvanced || delegated.Kind != recovery.CheckpointKeyDelegated ||
		delegated.Generation != advanced.Generation || advanced.Generation != previous[len(previous)-1].Generation+1 ||
		delegated.PublicKey == previous[1].PublicKey {
		t.Fatal("recovery fence did not activate a fresh key for the new trust generation")
	}
}
