//go:build integration && linux

package backup_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/recovery"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRecoveryStagedExecution(t *testing.T) {
	ctx, dsn, nodeDB := testkit.PostgresContainer(t)
	ctx = ports.WithRequestID(ctx, ports.RequestID(work.ID{63}))
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	installBackupSchema(t, ctx, admin)
	applyLaterMigrations(t, ctx, admin)
	seedRecoveryTargets(t, ctx, admin)
	recoveryDSN := targetRoleDSN(t, ctx, admin, dsn, postgres.Recovery)
	local := openTargetStore(t, ctx, recoveryDSN, postgres.Recovery)
	cli := newRestoreCLI(t, ctx, nodeDB, recoveryDSN)
	service, err := postgres.NewLocalRecoveryStore(local)
	must(t, err)
	api := openTargetRole(t, ctx, admin, dsn, postgres.API)
	administrator := bootstrapRecoveryAdministrator(t, ctx, admin, api, local)
	must(t, service.LockImportedArchive(ctx, installation, 2))
	keys := prepareRecoveryFence(t, ctx, admin, service, cli)
	session := administrator.login(t, ctx)
	cli.stage(t, ctx, recovery.AwaitingNodes, "continue")
	early := targetRef(t, "provider/00000000-0000-4000-8000-000000000044")
	requireError(t, service.HandOver(ctx, installation, early, "providers are not open yet"), recovery.ErrRestore)
	node := targetRef(t, "node/00000000-0000-4000-8000-000000000041")
	requireError(t, service.HandOver(ctx, installation, node, "nodes are excluded, not handed over"), recovery.ErrRestore)
	other := targetRef(t, "node/00000000-0000-4000-8000-000000000042")
	request := seedRecoveredNodeRequest(t, ctx, admin, node)
	administrator.approveNode(t, ctx, session, request)
	signer := openTargetRole(t, ctx, admin, dsn, postgres.Signer)
	issueRecoveredNode(t, ctx, admin, service, keys, signer, request)
	otherRequest := seedRecoveredNodeRequest(t, ctx, admin, other)
	administrator.approveNode(t, ctx, session, otherRequest)
	raceNodeApprovalAndExclusion(t, ctx, service, keys, signer, otherRequest, other)
	cli.stage(t, ctx, recovery.AwaitingProviders, "continue")

	account := targetRef(t, "provider/00000000-0000-4000-8000-000000000043")
	unreachable := targetRef(t, "provider/00000000-0000-4000-8000-000000000044")
	workerDSN := targetRoleDSN(t, ctx, admin, dsn, postgres.Worker)
	provider := seedRecoveryProviderStep(t, ctx, admin, session, account)
	cli.run(t, ctx, 1, "exclude", string(account.Reference()), "--reason", "queued reissue has not completed")
	t.Run("HeldProviderReissueBlocksExclusion", func(t *testing.T) {
		assertHeldProviderReissue(t, ctx, admin, service, account, provider.step)
	})
	cli.run(t, ctx, 1, "continue")
	runRecoveredProvider(t, ctx, admin, dsn, workerDSN, api, provider, func(ctx context.Context) error {
		return service.Exclude(ctx, installation, account, "attempt is waiting for ciphertext intake")
	})
	t.Run("ManualHandoverClosesResultUnknownReissue", func(t *testing.T) {
		checkManualHandover(t, ctx, admin, cli, recoveryDSN, session, account, unreachable)
	})
	cli.run(t, ctx, 0, "exclude", string(unreachable.Reference()), "--reason", "account grant withdrawn")
	cli.stage(t, ctx, recovery.AwaitingUnlock, "continue")
	cli.run(t, ctx, 1, "unlock", "--recovery-key", "/tmp/work-key")
	cli.stage(t, ctx, recovery.Unlocked, "unlock", "--recovery-key", "/tmp/recovery-key")
	status, err := service.Status(ctx, installation)
	must(t, err)
	var restoreLocked, issuingLocked bool
	must(t, admin.QueryRow(ctx, "SELECT restore_locked,issuance_locked FROM codename.installations WHERE id=$1", installation).
		Scan(&restoreLocked, &issuingLocked))
	if status.Stage != recovery.Unlocked || status.Generation != 3 || restoreLocked || issuingLocked {
		t.Fatalf("signed recovery did not reach unlocked: %+v", status)
	}
}

func assertHeldProviderReissue(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore,
	account recovery.TargetRef, step ports.StepKey,
) {
	t.Helper()
	const phase = `UPDATE codename.operations SET phase=$3, reason=$4 WHERE org_id=$1 AND id=$2`
	for _, reason := range []string{"result-unknown", "principal-revoked", "ai-disabled", "policy-changed", "cp-history-regressed", "risk-escalated"} {
		t.Run(reason, func(t *testing.T) {
			_, err := admin.Exec(ctx, phase, step.OrganizationID, step.OperationID, "Held", reason)
			must(t, err)
			requireError(t, service.Exclude(ctx, installation, account, "held reissue has not completed"), recovery.ErrRestore)
		})
	}
	_, err := admin.Exec(ctx, phase, step.OrganizationID, step.OperationID, "Queued", nil)
	must(t, err)
}

type stagedRecoveryKeys struct {
	authority *pki.Authority
	ca        *x509.Certificate
}

func prepareRecoveryFence(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore, cli restoreCLI) stagedRecoveryKeys {
	t.Helper()
	key, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	t.Cleanup(func() { clear(private) })
	workKey, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	ca, caKey, err := pki.CreateRoot(at, 48*time.Hour)
	must(t, err)
	defer clear(caKey)
	parsed, err := x509.ParseCertificate(ca)
	must(t, err)
	authority, err := pki.New(ca, caKey)
	must(t, err)
	recoverySign := func(data []byte) ([]byte, error) { return ed25519.Sign(private, data), nil }
	_, err = admin.Exec(ctx, `INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES ($1,'recovery-live','recovery',2,$2,$3::timestamptz-interval '1 day',$3::timestamptz+interval '2 days')`, installation, []byte(key), at)
	must(t, err)
	base, err := recovery.SignCheckpoint(recovery.Head{}, installation, 2, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+installation.String()), at, recoverySign)
	must(t, err)
	must(t, service.Replay(ctx, installation, base.Head, []recovery.Checkpoint{base}, key))
	cli.file(t, ctx, "/tmp/recovery-key", private.Seed())
	cli.file(t, ctx, "/tmp/node-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}))
	cli.file(t, ctx, "/tmp/work-key", workKey)
	fence := []string{"continue", "--recovery-key", "/tmp/recovery-key", "--node-ca", "/tmp/node-ca", "--work-key", "/tmp/work-key"}
	cli.run(t, ctx, 1, fence...)
	fence = append(fence, "--previous-cp-stopped")
	cli.stage(t, ctx, recovery.AwaitingAdministrator, fence...)
	cli.run(t, ctx, 1, fence...)
	verifyCommittedFence(t, ctx, admin, key)
	return stagedRecoveryKeys{authority: authority, ca: parsed}
}

func verifyCommittedFence(t *testing.T, ctx context.Context, admin *pgx.Conn, key ed25519.PublicKey) {
	t.Helper()
	var proof, digest []byte
	var sequence, generation int64
	must(t, admin.QueryRow(ctx, `SELECT p.recovery_proof,e.sequence,e.trust_generation,e.previous_digest
		FROM codename.trust_checkpoints p JOIN codename.recovery_checkpoint_entries e
		ON e.installation_id=p.installation_id AND e.entry_digest=p.checkpoint_digest WHERE p.installation_id=$1`, installation).
		Scan(&proof, &sequence, &generation, &digest))
	transition := new(agentv1.TrustTransition)
	must(t, workcodec.Decode(proof, transition))
	preimage, err := workcodec.SigningInput(transition)
	must(t, err)
	if sequence != 2 || generation != 3 || bytes.Equal(digest, make([]byte, 32)) ||
		transition.PreviousGeneration != 2 || transition.TrustGeneration != 3 || !ed25519.Verify(key, preimage, transition.Signature) {
		t.Fatal("the signed trust fence did not extend the authenticated checkpoint chain")
	}
}

func seedRecoveredNodeRequest(t *testing.T, ctx context.Context, admin *pgx.Conn, node recovery.TargetRef) ports.RecoveryNodeRequest {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(private)
	seal, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, private)
	must(t, err)
	fingerprint := sha256.Sum256(public)
	_, err = admin.Exec(ctx, `UPDATE codename.agents SET public_key_fingerprint=$3 WHERE org_id=$1 AND id=$2`,
		node.Organization, node.ID, fingerprint[:])
	must(t, err)
	at := time.Now().UTC().Truncate(time.Microsecond)
	enrollmentHash := sha256.Sum256(append([]byte("recovery-enrollment"), node.ID[:]...))
	enrollment := work.ID(enrollmentHash[:16])
	_, err = admin.Exec(ctx, `INSERT INTO codename.enrollments(org_id,id,target_id,agent_id,requested_roles,token_mac,consumed_at,
		csr_fingerprint,csr_der,delivery_public_key,trust_generation,expires_at,phase)
		VALUES ($1,$2,$3,$3,'{workload}',sha256(uuid_send($3::uuid)),$4,sha256($5),$5,$6,3,$4::timestamptz+interval '5 minutes','Pending')`,
		node.Organization, enrollment, node.ID, at, csr, seal.PublicKey().Bytes())
	must(t, err)
	return ports.RecoveryNodeRequest{Installation: installation, Organization: node.Organization, Agent: node.ID,
		Enrollment: enrollment, TrustGeneration: 3}
}

func issueRecoveredNode(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore, keys stagedRecoveryKeys,
	store *postgres.Store, request ports.RecoveryNodeRequest) {
	t.Helper()
	issue := bootstrap.RecoveryNodeSigner{Store: store, Installation: installation, Authority: keys.authority,
		PublicKey: keys.ca.PublicKey.(ed25519.PublicKey)}
	wrong := request
	wrong.TrustGeneration--
	_, err := issue.Issue(ctx, wrong)
	requireError(t, err, cpipc.ErrDenied)
	_, err = service.Continue(ctx, installation)
	requireError(t, err, recovery.ErrRestore)
	cert, err := store.IssueRecoveryNode(ctx, request, issue.PublicKey, func(node postgres.RecoveryNodeIdentity) (ports.Certificate, error) {
		// Force the signing time past the transaction start, even on a fast database.
		issued := time.Now().UTC().Truncate(time.Second).Add(time.Second)
		signed, _, err := keys.authority.Issue(node.Peer, node.Enrollment, node.Generation, node.PublicKey, issued, issued.Add(24*time.Hour))
		return signed, err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		t.Fatalf("could not issue recovered node: SQLSTATE %s, constraint %s", pgErr.Code, pgErr.ConstraintName)
	}
	must(t, err)
	replayed, err := issue.Issue(ctx, request)
	must(t, err)
	chain, err := x509.ParseCertificates(cert.ChainDER)
	must(t, err)
	if len(chain) != 2 || !bytes.Equal(cert.ChainDER, replayed.ChainDER) || chain[0].CheckSignatureFrom(keys.ca) != nil {
		t.Fatal("the signer did not issue the new-generation certificate idempotently")
	}
	var issued, activated time.Time
	must(t, admin.QueryRow(ctx, `SELECT issued_at, activated_at FROM codename.agent_certificates
		WHERE org_id=$1 AND agent_id=$2 AND serial=$3`, request.Organization, request.Agent, chain[0].SerialNumber.Bytes()).Scan(&issued, &activated))
	if !issued.Equal(chain[0].NotBefore) || !activated.Equal(issued) {
		t.Fatalf("recovered certificate issuance %s and activation %s do not match %s", issued, activated, chain[0].NotBefore)
	}
}

func raceNodeApprovalAndExclusion(t *testing.T, ctx context.Context, service *postgres.RecoveryStore,
	keys stagedRecoveryKeys, store *postgres.Store, request ports.RecoveryNodeRequest, target recovery.TargetRef,
) {
	t.Helper()
	issue := bootstrap.RecoveryNodeSigner{Store: store, Installation: installation, Authority: keys.authority,
		PublicKey: keys.ca.PublicKey.(ed25519.PublicKey)}
	start, reapproved, excluded := make(chan struct{}), make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		_, err := issue.Issue(ctx, request)
		reapproved <- err
	}()
	go func() {
		<-start
		excluded <- service.Exclude(ctx, installation, target, "node retired during recovery")
	}()
	close(start)
	approvalErr, exclusionErr := <-reapproved, <-excluded
	if (approvalErr == nil) == (exclusionErr == nil) {
		t.Fatalf("exactly one node operation must succeed: approval=%v exclusion=%v", approvalErr, exclusionErr)
	}
	if approvalErr != nil {
		requireError(t, approvalErr, cpipc.ErrDenied)
	} else {
		requireError(t, exclusionErr, recovery.ErrRestore)
	}
}

type recoveryProviderFixture struct {
	step                   ports.StepKey
	version                ports.SecretVersionRef
	account, group, tunnel work.ID
}

func seedRecoveryProviderStep(t *testing.T, ctx context.Context, admin *pgx.Conn, actor ports.HumanSession,
	account recovery.TargetRef) recoveryProviderFixture {
	t.Helper()
	operation, plan, group, tunnel := work.ID{21}, work.ID{22}, work.ID{23}, work.ID{24}
	version := ports.SecretVersionRef{SecretID: work.ID{25}, VersionID: work.ID{26}, Purpose: "connector"}
	step := ports.StepKey{OrganizationID: account.Organization, OperationID: ports.OperationID(operation),
		HolderID: work.ID{27}, TrustGeneration: 3, Step: 1}
	expires := time.Now().Add(time.Hour)
	binding, err := json.Marshal(map[string]any{"providerMaterial": postgres.ProviderMaterialBinding{
		Step: step.Step, Version: version, Account: account.ID, Target: tunnel, Generation: 1, ExpiresAt: expires}})
	must(t, err)
	org := account.Organization
	queries := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO codename.placement_groups (org_id,id,name,runtime,edge_server_id) VALUES ($1,$2,'restore-group','docker',$3)`,
			[]any{org, group, "00000000-0000-4000-8000-000000000041"}},
		{`INSERT INTO codename.tunnels (org_id,id,group_id,account_id,remote_id,phase) VALUES ($1,$2,$3,$4,$5,'Connected')`, []any{org, tunnel, group, account.ID, tunnel}},
		{`INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode,platform_generated)
			VALUES ($1,$2,'RECOVERY_CONNECTOR','file',true)`, []any{org, version.SecretID}},
		{`INSERT INTO codename.change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
			typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
			VALUES ($1,$2,$3,'human','recovery-provider-reissue','organization',$1,sha256('r5'),sha256('r5'),sha256('r5'),
			$4,'[]',1,1,3,'sensitive','instant',1,'Applied',$5)`, []any{org, plan, work.ID(actor.Subject), binding, expires}},
		{`INSERT INTO codename.operations(org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,
			authority,authority_ref,trust_generation,policy_generation)
			VALUES ($1,$2,$3,sha256('r5'),$4,'organization',$1,'recovery-provider-reissue','organization','managed',$4,3,1)`,
			[]any{org, operation, plan, work.ID(actor.Subject)}},
		{`INSERT INTO codename.operation_steps(org_id,operation_id,step_no,work_digest) VALUES ($1,$2,1,sha256('r5-step'))`, []any{org, operation}},
	}
	for _, query := range queries {
		_, err := admin.Exec(ctx, query.sql, query.args...)
		must(t, err)
	}
	return recoveryProviderFixture{step: step, version: version, account: account.ID, group: group, tunnel: tunnel}
}

func TestRecoveryEmergencyCLI(t *testing.T) {
	ctx, dsn, node := testkit.PostgresContainer(t)
	ctx = ports.WithRequestID(ctx, ports.RequestID(work.ID{63}))
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	fixture := openEmergencyFixture(t, ctx, admin, dsn)
	cli := newRestoreCLI(t, ctx, node, fixture.recoveryDSN)
	t.Run("CheckpointCredentialUIDs", func(t *testing.T) { checkCheckpointCredentialUIDs(t, ctx, cli) })
	cli.database(t, ctx, "/tmp/api-dsn", fixture.apiDSN)
	cli.file(t, ctx, "/tmp/identity-key", fixture.owner.key[:])
	stale := seedEmergencyEvidence(t, ctx, admin, fixture)
	keys := prepareEmergencyCLIKeys(t, ctx, admin, cli)
	cli.run(t, ctx, 1, "continue", "--recovery-kit", "/tmp/restore-kit")
	cli.stage(t, ctx, recovery.CheckpointUnavailable, "status")
	assertCheckpointRestorePending(t, ctx, fixture.local, true)
	t.Run("ProviderCredentialRevocationIsWriteOnce", func(t *testing.T) {
		assertEmergencyProviderRevocationIsWriteOnce(t, ctx, fixture.recoveryDSN)
	})
	args := []string{"unlock", "--break-glass", "--recovery-key", "/tmp/recovery-key",
		"--reason", "checkpoint storage lost", "--operator-session-file", "/tmp/operator-session",
		"--db-logins-file", "/tmp/database-logins"}
	prepareEmergencyDatabaseLogins(t, ctx, cli, dsn)
	must(t, stale.Token.Reveal(func(raw []byte) error { cli.file(t, ctx, "/tmp/operator-session", raw); return nil }))
	cli.run(t, ctx, 1, args...)
	fresh := fixture.owner.loginAt(t, ctx, time.Now())
	defer fresh.Token.Destroy()
	must(t, fresh.Token.Reveal(func(raw []byte) error { cli.file(t, ctx, "/tmp/operator-session", raw); return nil }))
	data := cli.run(t, ctx, 0, args...)
	assertEmergencyEffects(t, ctx, admin, data, fixture.other, fresh.Session)
	replacement := reopenEmergencyDatabaseLogins(t, ctx, cli, data, dsn, &fixture.owner)
	fence := []string{"continue", "--previous-cp-stopped", "--recovery-key", "/tmp/recovery-key",
		"--node-ca", "/tmp/node-ca", "--work-key", "/tmp/work-key"}
	cli.stage(t, ctx, recovery.AwaitingAdministrator, fence...)
	assertCheckpointRestorePending(t, ctx, replacement, false)
	verifyCommittedEmergencyFence(t, ctx, admin, keys)
	newLogin := fixture.owner.loginAt(t, ctx, time.Now().Add(30*time.Second))
	defer newLogin.Token.Destroy()
	cli.stage(t, ctx, recovery.AwaitingNodes, "continue")
	for _, id := range []string{"41", "42"} {
		ref := "org/" + restoreOrg + "/node/00000000-0000-4000-8000-0000000000" + id
		cli.run(t, ctx, 0, "exclude", ref, "--reason", "node retired")
	}
	cli.stage(t, ctx, recovery.AwaitingProviders, "continue")
	for _, id := range []string{"43", "44"} {
		ref := "org/" + restoreOrg + "/provider/00000000-0000-4000-8000-0000000000" + id
		cli.run(t, ctx, 0, "exclude", ref, "--reason", "provider will be onboarded again")
	}
	cli.stage(t, ctx, recovery.AwaitingUnlock, "continue")
	cli.stage(t, ctx, recovery.Unlocked, "unlock", "--recovery-key", "/tmp/recovery-key")
	assertCheckpointRestorePending(t, ctx, replacement, false)
}

func assertCheckpointRestorePending(t *testing.T, ctx context.Context, store *postgres.Store, want bool) {
	t.Helper()
	got, err := store.CheckpointRestorePending(ctx, installation)
	must(t, err)
	if got != want {
		t.Fatalf("checkpoint verification pending: got %t, want %t", got, want)
	}
}

func assertEmergencyProviderRevocationIsWriteOnce(t *testing.T, ctx context.Context, login string) {
	t.Helper()
	conn, err := pgx.Connect(ctx, login)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_recovery")
	must(t, err)
	_, err = tx.Exec(ctx, "SELECT set_config('app.installation_id',$1,true),set_config('app.org_id',$2,true)", installation.String(), restoreOrg)
	must(t, err)
	const version = "00000000-0000-4000-8000-000000000043"
	const revoke = "UPDATE codename.secret_versions SET revoked_at=$3 WHERE org_id=$1 AND id=$2"
	savepoint, err := tx.Begin(ctx)
	must(t, err)
	_, err = savepoint.Exec(ctx, revoke, restoreOrg, version, nil)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("keeping the revocation NULL: got %v, want 42501", err)
	}
	must(t, savepoint.Rollback(ctx))
	first := time.Now().UTC().Truncate(time.Microsecond)
	rows, err := tx.Exec(ctx, revoke, restoreOrg, version, first)
	must(t, err)
	if rows.RowsAffected() != 1 {
		t.Fatalf("recovery role could not first revoke the provider credential: %d rows", rows.RowsAffected())
	}
	rows, err = tx.Exec(ctx, revoke, restoreOrg, version, first.Add(time.Second))
	must(t, err)
	if rows.RowsAffected() != 0 {
		t.Fatalf("recovery role rewrote the original revocation: %d rows", rows.RowsAffected())
	}
	var stored time.Time
	must(t, tx.QueryRow(ctx, "SELECT revoked_at FROM codename.secret_versions WHERE org_id=$1 AND id=$2", restoreOrg, version).
		Scan(&stored))
	if !stored.Equal(first) {
		t.Fatalf("revocation timestamp changed: got %s, want %s", stored, first)
	}
}

type emergencyFixture struct {
	recoveryDSN, apiDSN string
	owner               recoveryAdministrator
	service             *postgres.RecoveryStore
	local               *postgres.Store
	other               work.ID
}

func openEmergencyFixture(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string) emergencyFixture {
	t.Helper()
	installBackupSchema(t, ctx, admin)
	applyRecoveryMigration(t, ctx, admin, "identity_generations")
	installRecoveryTargetsSchema(t, ctx, admin)
	for _, migration := range []string{"checkpoint_credential_generation", "recovery_emergency_revocation", "recovery_revocations_write_once"} {
		applyRecoveryMigration(t, ctx, admin, migration)
	}
	seedRecoveryTargets(t, ctx, admin)
	f := emergencyFixture{
		recoveryDSN: targetRoleDSN(t, ctx, admin, dsn, postgres.Recovery),
		apiDSN:      targetRoleDSN(t, ctx, admin, dsn, postgres.API),
	}
	local := openTargetStore(t, ctx, f.recoveryDSN, postgres.Recovery)
	f.local = local
	api := openTargetStore(t, ctx, f.apiDSN, postgres.API)
	var err error
	f.service, err = postgres.NewLocalRecoveryStore(local)
	must(t, err)
	f.owner = bootstrapRecoveryAdministrator(t, ctx, admin, api, local)
	must(t, admin.QueryRow(ctx, `INSERT INTO codename.users(id,installation_id,account_name,password_phc,mfa_ciphertext)
		SELECT '00000000-0000-4000-8000-000000000098',installation_id,'restored-user',password_phc,mfa_ciphertext
		FROM codename.users WHERE account_name='restore-admin' RETURNING id`).Scan(&f.other))
	return f
}

func seedEmergencyEvidence(t *testing.T, ctx context.Context, admin *pgx.Conn, f emergencyFixture) identity.IssuedSession {
	t.Helper()
	stale := f.owner.loginAt(t, ctx, time.Now().Add(-30*time.Second))
	t.Cleanup(stale.Token.Destroy)
	seedEmergencyRevocableWork(t, ctx, admin, stale.Session)
	must(t, f.service.LockImportedArchive(ctx, installation, 2))
	return stale
}

func seedEmergencyRecoveryKey(t *testing.T, ctx context.Context, admin *pgx.Conn, key ed25519.PublicKey) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.trust_keys(installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
		VALUES ($1,'recovery-live','recovery',2,$2,now()-interval '1 day',now()+interval '2 days')`, installation, []byte(key))
	must(t, err)
}

func prepareEmergencyCLIKeys(t *testing.T, ctx context.Context, admin *pgx.Conn, cli restoreCLI) ed25519.PublicKey {
	t.Helper()
	key, signingKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(signingKey)
	workKey, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	ca, caSecret, err := pki.CreateRoot(time.Now().Add(-time.Minute), 48*time.Hour)
	must(t, err)
	defer clear(caSecret)
	seedEmergencyRecoveryKey(t, ctx, admin, key)
	cli.file(t, ctx, "/tmp/recovery-key", signingKey.Seed())
	cli.file(t, ctx, "/tmp/node-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca}))
	cli.file(t, ctx, "/tmp/work-key", workKey)
	kit, err := json.Marshal(map[string]string{"checkpoint_verify_key": hex.EncodeToString(key)})
	must(t, err)
	cli.file(t, ctx, "/tmp/restore-kit", kit)
	return key
}

func assertEmergencyEffects(t *testing.T, ctx context.Context, admin *pgx.Conn, data []byte, other work.ID, session ports.HumanSession) {
	t.Helper()
	var result struct {
		Status   recovery.Status          `json:"status"`
		Affected postgres.EmergencyReport `json:"affected"`
	}
	must(t, json.Unmarshal(data, &result))
	assertEmergencyReport(t, ctx, admin, result.Status, result.Affected, other, session)
}

func assertEmergencyReport(t *testing.T, ctx context.Context, admin *pgx.Conn, status recovery.Status,
	report postgres.EmergencyReport, other work.ID, session ports.HumanSession,
) {
	t.Helper()
	affectedOrg := slices.IndexFunc(report.Organizations, func(entry postgres.EmergencyOrganization) bool {
		return entry.Organization.String() == restoreOrg
	})
	if status.Stage != recovery.AwaitingFence || !status.Emergency ||
		!slices.Contains(report.DisabledUsers, other) || !slices.Contains(report.Sessions, session.ID) || affectedOrg < 0 {
		t.Fatalf("unexpected emergency report: %+v", report)
	}
	affected := report.Organizations[affectedOrg]
	if len(affected.Providers) != 2 || len(affected.APITokens) != 3 || len(affected.Confirmation) != 1 || len(affected.Nodes) != 1 {
		t.Fatalf("unexpected revoked authorization: %+v", affected)
	}
	var revoked, disabled, audited bool
	must(t, admin.QueryRow(ctx, `SELECT (SELECT revoked_at IS NOT NULL FROM codename.human_sessions WHERE id=$1),
		(SELECT disabled_at IS NOT NULL FROM codename.users WHERE id=$2),
		EXISTS (SELECT FROM codename.installation_audit WHERE action='restore.break-glass' AND safe_fields->>'reason'='checkpoint storage lost')`,
		session.ID, other).Scan(&revoked, &disabled, &audited))
	if !revoked || !disabled || !audited {
		t.Fatal("emergency effects or audit were not committed")
	}
}

func seedEmergencyRevocableWork(t *testing.T, ctx context.Context, admin *pgx.Conn, session ports.HumanSession) {
	t.Helper()
	const (
		project     = "00000000-0000-4000-8000-000000000011"
		environment = "00000000-0000-4000-8000-000000000012"
		app         = "00000000-0000-4000-8000-000000000013"
	)
	type query struct {
		sql  string
		args []any
	}
	user := work.ID(session.Subject)
	for _, seed := range []query{
		{`INSERT INTO codename.environments(org_id,project_id,id,name) VALUES ($1,$2,$3,'emergency')`, []any{restoreOrg, project, environment}},
		{`INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec)
			VALUES ($1,$2,$3,$4,'emergency',sha256('spec'),'{}')`, []any{restoreOrg, project, environment, app}},
		{`INSERT INTO codename.api_tokens(org_id,id,project_id,environment_id,application_id,issued_by,kind,scope_names,
			max_risk,toolsets,credential_generation,trust_generation,expires_at)
			SELECT $1,id,$2,$3,$4,$5,kind,ARRAY['fixture'],CASE WHEN kind='ai' THEN 'sensitive'::codename.risk END,
			    CASE WHEN kind='ai' THEN ARRAY['fixture'] END,1,2,now()+interval '1 hour'
			FROM (VALUES ($6::uuid,'pat'),($7::uuid,'ci'),($8::uuid,'ai')) f(id,kind)`,
			[]any{restoreOrg, project, environment, app, user, work.ID{91}, work.ID{92}, work.ID{93}}},
		{`INSERT INTO codename.confirmation_tokens(org_id,id,project_id,environment_id,issued_by,token_mac,risk_level,max_changes,
			trust_generation,policy_generation,expires_at) VALUES ($1,$2,$3,$4,$5,sha256('ct'),'sensitive',1,2,1,now()+interval '1 hour')`,
			[]any{restoreOrg, work.ID{94}, project, environment, user}},
		{`INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,
			certificate_chain_der,issued_at,expires_at)
			VALUES ($1,'00000000-0000-4000-8000-000000000041','\x25',2,1,'\x42',now(),now()+interval '1 day')`, []any{restoreOrg}},
	} {
		_, err := admin.Exec(ctx, seed.sql, seed.args...)
		must(t, err)
	}
}

func verifyCommittedEmergencyFence(t *testing.T, ctx context.Context, admin *pgx.Conn, key ed25519.PublicKey) {
	t.Helper()
	var proof []byte
	must(t, admin.QueryRow(ctx, `SELECT recovery_proof FROM codename.trust_checkpoints WHERE trust_generation=3`).Scan(&proof))
	transition := &agentv1.TrustTransition{}
	must(t, workcodec.Decode(proof, transition))
	body, err := workcodec.SigningInput(transition)
	must(t, err)
	if !ed25519.Verify(key, body, transition.Signature) {
		t.Fatal("emergency fence was not signed by the recovery kit key")
	}
}
