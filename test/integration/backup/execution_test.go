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
	"encoding/json"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/recovery"
	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
)

func TestRecoveryStagedExecution(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = admin.Close(ctx) })
	installBackupSchema(t, ctx, admin)
	installRecoveryTargetsSchema(t, ctx, admin)
	applyRecoveryMigration(t, ctx, admin, "recovery_node_approval")
	seedRecoveryTargets(t, ctx, admin)
	local := openTargetRole(t, ctx, admin, dsn, postgres.Recovery)
	service, err := postgres.NewLocalRecoveryStore(local)
	must(t, err)
	must(t, service.LockImportedArchive(ctx, installation, 2))
	keys := prepareRecoveryFence(t, ctx, admin, service)

	api := openTargetRole(t, ctx, admin, dsn, postgres.API)
	session := createRecoveryAdministrator(t, ctx, admin, api)
	advanceRecoveryStage(t, ctx, service, recovery.AwaitingNodes)
	node := targetRef(t, "node/00000000-0000-4000-8000-000000000041")
	other := targetRef(t, "node/00000000-0000-4000-8000-000000000042")
	request := seedRecoveredNodeApproval(t, ctx, admin, session, node)
	signer := openTargetRole(t, ctx, admin, dsn, postgres.Signer)
	issueRecoveredNode(t, ctx, service, keys, signer, request)
	must(t, service.Exclude(ctx, installation, other, "node not available for recovery"))
	advanceRecoveryStage(t, ctx, service, recovery.AwaitingProviders)

	account := targetRef(t, "provider/00000000-0000-4000-8000-000000000043")
	unreachable := targetRef(t, "provider/00000000-0000-4000-8000-000000000044")
	worker := openTargetRole(t, ctx, admin, dsn, postgres.Worker)
	provider := seedRecoveryProviderStep(t, ctx, admin, session, account)
	applyRecoveredProvider(t, ctx, worker, api, provider)
	must(t, service.Exclude(ctx, installation, unreachable, "account grant withdrawn"))
	advanceRecoveryStage(t, ctx, service, recovery.AwaitingUnlock)
	requireError(t, service.Unlock(ctx, installation, keys.workKey), recovery.ErrRestore)
	must(t, service.Unlock(ctx, installation, keys.recoveryKey))
	status, err := service.Status(ctx, installation)
	must(t, err)
	var restoreLocked, issuingLocked bool
	must(t, admin.QueryRow(ctx, "SELECT restore_locked,issuance_locked FROM codename.installations WHERE id=$1", installation).
		Scan(&restoreLocked, &issuingLocked))
	if status.Stage != recovery.Unlocked || status.Generation != 3 || restoreLocked || issuingLocked {
		t.Fatalf("signed recovery did not reach unlocked: %+v", status)
	}
}

type stagedRecoveryKeys struct {
	recoveryKey, workKey ed25519.PublicKey
	authority            *pki.Authority
	ca                   *x509.Certificate
}

func prepareRecoveryFence(t *testing.T, ctx context.Context, admin *pgx.Conn, service *postgres.RecoveryStore) stagedRecoveryKeys {
	t.Helper()
	key, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(private)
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
	proof := func(name string, previous, next work.Generation, digest work.Digest) ([]byte, error) {
		value := &agentv1.TrustTransition{InstallationId: installation.String(), PreviousGeneration: uint64(previous),
			TrustGeneration: uint64(next), KeyId: name, TrustManifestDigest: digest[:]}
		preimage, err := workcodec.SigningInput(value)
		if err != nil {
			return nil, err
		}
		value.Signature = ed25519.Sign(private, preimage)
		return workcodec.Canonical(value)
	}
	fence := postgres.RecoveryFence{NodeCA: parsed, WorkKey: workKey, Key: key, Sign: recoverySign, Proof: proof}
	wrong := fence
	wrong.Key = workKey
	requireError(t, service.Fence(ctx, installation, wrong), recovery.ErrRestore)
	must(t, service.Fence(ctx, installation, fence))
	requireError(t, service.Fence(ctx, installation, fence), recovery.ErrRestore)
	verifyCommittedFence(t, ctx, admin, key)
	return stagedRecoveryKeys{recoveryKey: key, workKey: workKey, authority: authority, ca: parsed}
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

func createRecoveryAdministrator(t *testing.T, ctx context.Context, admin *pgx.Conn, api *postgres.Store) ports.HumanSession {
	t.Helper()
	account := work.ID{12}
	_, err := admin.Exec(ctx, `INSERT INTO codename.users (id,installation_id,account_name,password_phc,mfa_ciphertext)
		VALUES ($1,$2,'restore-admin','$argon2id$fixture','')`, account, installation)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.installation_owners VALUES ($1,$2)`, installation, restoreOrg)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.memberships (org_id,user_id,role) VALUES ($1,$2,'admin')`, restoreOrg, account)
	must(t, err)
	identityKey := secretvalue.New(make([]byte, 32))
	defer identityKey.Destroy()
	backend, err := postgres.NewIdentityStore(api, installation, identityKey)
	must(t, err)
	started := time.Now().UTC().Truncate(time.Microsecond)
	session := ports.HumanSession{ID: work.ID{13}, Subject: ports.SubjectID(account), ExpiresAt: started.Add(time.Hour)}
	must(t, backend.InIdentityTx(ctx, installation, func(ctx context.Context, rows identity.Rows) error {
		return rows.InsertSession(ctx, identity.Session{HumanSession: session, MAC: work.Digest{1}, CredentialGeneration: 1,
			TrustGeneration: 3, AuthenticatedAt: started, RecentMFAAt: started, LastSeenAt: started})
	}))
	return session
}

func advanceRecoveryStage(t *testing.T, ctx context.Context, service *postgres.RecoveryStore, want recovery.Stage) {
	t.Helper()
	status, err := service.Continue(ctx, installation)
	must(t, err)
	if status.Stage != want || status.Generation != 3 {
		t.Fatalf("status=%+v, expected stage=%s", status, want)
	}
}

func seedRecoveredNodeApproval(t *testing.T, ctx context.Context, admin *pgx.Conn, session ports.HumanSession,
	node recovery.TargetRef) ports.RecoveryNodeRequest {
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
	challenge, enrollment := work.ID{19}, work.ID{20}
	_, err = admin.Exec(ctx, `INSERT INTO codename.enrollments(org_id,id,target_id,agent_id,requested_roles,token_mac,consumed_at,
		csr_fingerprint,csr_der,delivery_public_key,trust_generation,expires_at,phase)
		VALUES ($1,$2,$3,$3,'{workload}',sha256('r5-recovery-token'),$4,sha256($5),$5,$6,3,$4::timestamptz+interval '5 minutes','Pending')`,
		node.Organization, enrollment, node.ID, at, csr, seal.PublicKey().Bytes())
	must(t, err)
	seedRecoveryNodeMFA(t, ctx, admin, session, node.Organization, enrollment, challenge, at)
	return ports.RecoveryNodeRequest{Installation: installation, Organization: node.Organization, Agent: node.ID,
		Enrollment: enrollment, TrustGeneration: 3}
}

func seedRecoveryNodeMFA(t *testing.T, ctx context.Context, admin *pgx.Conn, session ports.HumanSession,
	org, enrollment, challenge work.ID, at time.Time) {
	t.Helper()
	_, err := admin.Exec(ctx, `INSERT INTO codename.step_up_challenges(id,session_id,operation_id,request_digest,challenge_expires_at)
		VALUES ($1,$2,'approveEnrollment',sha256('r5-restore-node'),$3::timestamptz+interval '5 minutes')`, challenge, session.ID, at)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.mfa_consumptions(challenge_id,session_id,consumed_at) VALUES($1,$2,$3)`, challenge, session.ID, at)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.enrollment_decisions(org_id,enrollment_id,approver_id,mfa_at,mfa_challenge_id,csr_fingerprint)
		SELECT org_id,id,$3,$4,$5,csr_fingerprint FROM codename.enrollments WHERE org_id=$1 AND id=$2`,
		org, enrollment, work.ID(session.Subject), at, challenge)
	must(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.enrollments SET phase='Approved',request_approved_by=$3,request_approved_at=$4
		WHERE org_id=$1 AND id=$2`, org, enrollment, work.ID(session.Subject), at)
	must(t, err)
}

func issueRecoveredNode(t *testing.T, ctx context.Context, service *postgres.RecoveryStore, keys stagedRecoveryKeys,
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
	cert, err := issue.Issue(ctx, request)
	must(t, err)
	replayed, err := issue.Issue(ctx, request)
	must(t, err)
	chain, err := x509.ParseCertificates(cert.ChainDER)
	must(t, err)
	if len(chain) != 2 || !bytes.Equal(cert.ChainDER, replayed.ChainDER) || chain[0].CheckSignatureFrom(keys.ca) != nil {
		t.Fatal("the signer did not issue the new-generation certificate idempotently")
	}
}

type recoveryProviderFixture struct {
	step    ports.StepKey
	version ports.SecretVersionRef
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
		{`INSERT INTO codename.tunnels (org_id,id,group_id,account_id,phase) VALUES ($1,$2,$3,$4,'Connected')`, []any{org, tunnel, group, account.ID}},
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
	return recoveryProviderFixture{step: step, version: version}
}

func applyRecoveredProvider(t *testing.T, ctx context.Context, worker, api *postgres.Store, fixture recoveryProviderFixture) {
	t.Helper()
	_, err := worker.Acquire(ctx, fixture.step)
	requireError(t, err, postgres.ErrWritesLocked)
	fence, err := worker.AcquireProviderStep(ctx, fixture.step)
	must(t, err)
	ref := ports.ApprovedStepRef{Key: fixture.step, Fence: fence}
	approved, err := worker.BeginProviderMaterialAttempt(ctx, installation, ref)
	must(t, err)
	if approved.AttemptStartedAt.IsZero() || approved.Version != fixture.version {
		t.Fatal("provider attempt did not bind its approved version before issue")
	}
	intake := postgres.ProviderIntake{Store: api, Installation: installation, ActiveKey: func(m ports.SealedProviderMaterial) bool {
		return m.Version == fixture.version && m.Sealed.KeyID == (work.Digest{1})
	}}
	material := ports.SealedProviderMaterial{Version: fixture.version,
		Sealed: ports.SealedValue{KeyID: work.Digest{1}, Ciphertext: make([]byte, 48)}}
	_, err = intake.AcceptIssued(ctx, ref, material)
	must(t, err)
	must(t, worker.CompleteProviderStep(ctx, fence, ports.StepReceipt{WorkDigest: fence.WorkDigest,
		Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}}))
}
