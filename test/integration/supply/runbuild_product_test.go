//go:build integration

package supply_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	agent "github.com/codename-dev/codename/internal/agent/bootstrap"
	cp "github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/jackc/pgx/v5"
)

func TestRunBuildProductSignsSealsAndCommitsReceipt(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("requires isolated DinD, rootless BuildKit, Distribution and PostgreSQL")
	}
	ctx, dsn := testkit.PostgresWithTimeout(t, 3*time.Minute)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	docker := newDockerLab(t)
	docker.ensureImage(t, ctx, buildkit.Image)
	docker.ensureImage(t, ctx, buildkit.NetworkImage)
	distribution := distributionFixture(t, ctx, docker)
	registry := distributionTransport(t, distribution)
	commit := strings.Repeat("a", 40)
	git := buildGitHubTransport(t, commit)
	lab := newRunBuildProduct(t, ctx, dsn, distribution.URL, commit, docker)
	fixture := lab.fixture
	fixture.GitHub = github.New(git)
	fixture.JWT = func() secretvalue.Value { return secretvalue.New([]byte("jwt.fixture")) }
	gateway, err := fixture.Start(ctx)
	requireNoError(t, err)
	t.Cleanup(func() { cancel(); requireNoError(t, gateway.Wait()) })
	errorsFromRoles := make(chan error, 2)
	nodeReady := make(chan struct{})
	var rejectCheckout atomic.Bool
	go func() { errorsFromRoles <- fixture.ProcessReceipts(ctx, lab.job.Ref.Organization) }()
	go func() {
		errorsFromRoles <- agent.ServeBuilderFixture(ctx, lab.runtime, lab.session, "https://"+gateway.Address,
			func(ctx context.Context, scope, method, address string, headers map[string][]string, body []byte) (int, map[string][]string, []byte, error) {
				if strings.HasPrefix(address, "https://api.github.com/") {
					if strings.HasPrefix(address, "https://api.github.com/app/") {
						return 0, nil, nil, errors.New("agent attempted GitHub App exchange")
					}
					if strings.Contains(address, "/git/commits/") && rejectCheckout.CompareAndSwap(false, true) {
						return 503, nil, nil, nil
					}
					return git(ctx, scope, method, address, headers, body)
				}
				if !slices.Equal(headers["Authorization"], []string{"Bearer fixture-registry-push-canary"}) {
					return 0, nil, nil, errors.New("fixture registry did not receive the approved push credential")
				}
				return registry(ctx, scope, method, address, headers, body)
			}, nodeReady)
	}()
	wrong := lab.job
	source := *wrong.Source.Git
	wrong.Source.Git = &source
	source.ClaimedURL = "https://github.com/example/mismatch"
	if _, err := fixture.Build(ctx, wrong); errcode.Of(err) != errcode.RUN002 {
		t.Fatalf("repository claim rejection = %v", err)
	}
	var issued int
	requireNoError(t, lab.db.QueryRow(ctx, "SELECT count(*) FROM codename.signed_envelopes").Scan(&issued))
	if issued != 0 {
		t.Fatalf("signed %d envelopes for a mismatched repository claim", issued)
	}
	select {
	case <-nodeReady:
	case err := <-errorsFromRoles:
		t.Fatalf("fixture role ended before builder readiness: %v (%v)", err, errors.Unwrap(err))
	case <-time.After(25 * time.Second):
		t.Fatal("builder isolation did not become ready")
	}
	buildCtx, stopBuild := context.WithTimeout(ctx, 75*time.Second)
	defer stopBuild()
	if _, err := fixture.Build(buildCtx, lab.job); errcode.Of(err) != errcode.RUN002 || !rejectCheckout.Load() {
		t.Fatalf("transient checkout did not produce E-RUN-002: %v", err)
	}
	var retry interface{ RetryAfter() time.Duration }
	if _, err := fixture.Build(buildCtx, lab.job); !errors.As(err, &retry) || retry.RetryAfter() < 4*time.Minute || retry.RetryAfter() > 5*time.Minute {
		t.Fatalf("first attempt did not schedule a five-minute retry: %v", err)
	}
	_, err = lab.db.Exec(ctx, `UPDATE codename.builder_terminal_receipts SET verified_at=verified_at-interval '5 minutes'
WHERE operation_id=$1 AND step_no=$2 AND phase='Rejected'`, work.ID(lab.job.Ref.Operation).String(), work.BuildStepStart)
	requireNoError(t, err)
	result, err := fixture.Build(buildCtx, lab.job)
	if err != nil {
		select {
		case roleErr := <-errorsFromRoles:
			t.Logf("fixture role exited: %v (%v)", roleErr, errors.Unwrap(roleErr))
		default:
		}
		var receipts string
		_ = lab.db.QueryRow(t.Context(), `SELECT coalesce(string_agg(i.authorized_action||':'||coalesce(r.phase,'pending'),' ' ORDER BY i.step_no),'')
FROM codename.step_signing_intents i LEFT JOIN codename.work_receipts r USING(org_id,operation_id,step_no,sequence_no)`).Scan(&receipts)
		t.Fatalf("build dispatch: %v, receipts %s", err, receipts)
	}
	lab.assertReceipt(t, ctx, result)
	var digest []byte
	requireNoError(t, lab.db.QueryRow(ctx, `SELECT image_digest::bytea FROM codename.verified_builder_evidence WHERE id=$1`, result.String()).Scan(&digest))
	image, err := distributionClient(t, distribution).Resolve(ctx, "sha256:"+hex.EncodeToString(digest), secretvalue.Value{})
	requireNoError(t, err)
	if !bytes.Equal(digest, image.Digest[:]) {
		t.Fatal("published digest differs from the verified node receipt")
	}
}

type buildProductLab struct {
	db      *pgx.Conn
	fixture cp.RunBuildFixture
	job     ports.SupplyJob
	runtime agent.RuntimeConfig
	session agent.RuntimeSession
}

type productBuildKey ed25519.PrivateKey

func (p productBuildKey) PublicKey() [32]byte {
	return [32]byte(ed25519.PrivateKey(p).Public().(ed25519.PublicKey))
}
func (p productBuildKey) Sign(raw []byte) ([]byte, error) {
	return ed25519.Sign(ed25519.PrivateKey(p), raw), nil
}

func runBuildID(n byte) work.ID {
	return work.ID{6: 0x40, 8: 0x80, 15: n}
}

func newRunBuildProduct(t *testing.T, ctx context.Context, dsn, registry, commit string, docker dockerLab) buildProductLab {
	t.Helper()
	db, err := pgx.Connect(ctx, dsn)
	requireNoError(t, err)
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	dsns := buildProductDB(t, ctx, db, dsn)
	scope := model.ScopeRef{InstallationID: runBuildID(1), OrganizationID: runBuildID(2), ProjectID: runBuildID(3), EnvironmentID: runBuildID(4)}
	job := ports.SupplyJob{Scope: scope, Application: runBuildID(5),
		Ref: ports.SupplyWorkRef{Organization: scope.OrganizationID, Operation: ports.OperationID(runBuildID(6)), TrustGeneration: 1},
		Source: ports.DeploymentSource{Registry: runBuildID(7), RegistryGeneration: 1, Repository: registry + "/fixture/gc", PushCredential: runBuildID(8),
			Git: &ports.DeploymentGitSource{ClaimedURL: "https://github.com/example/approved",
				Revision:   ports.SourceRevision{Source: ports.SourceConnectionRef(runBuildID(9)), Ref: "refs/heads/main", Commit: commit},
				Generation: 1, Repository: 34, Installation: 12, AppKey: runBuildID(10), Pool: runBuildID(11), PoolGeneration: 1,
				Platform: "linux/amd64", MaxConcurrent: 1, Builders: []ports.BuildMember{{Server: runBuildID(12), Generation: 1}},
				Build: ports.DockerfileInput{Context: "service", Dockerfile: "Containerfile", Strategy: "dockerfile", Target: "fixture"}}}}
	job.Artifact = work.BuildArtifactID(scope.OrganizationID, work.ID(job.Ref.Operation), runBuildID(18))
	lab := buildProductLab{db: db, job: job}
	lab.seedApproval(t, ctx, registry)
	lab.fixture.Keys = lab.seedRegistryMaterial(t, ctx)
	lab.configureNode(t, ctx, docker)
	lab.fixture.SignerStore, err = postgres.Open(ctx, dsns["signer"], postgres.Signer, 4)
	requireNoError(t, err)
	t.Cleanup(lab.fixture.SignerStore.Close)
	lab.fixture.WorkerStore, err = postgres.OpenWorker(ctx, dsns["worker"], scope.InstallationID, 8, time.Minute)
	requireNoError(t, err)
	t.Cleanup(lab.fixture.WorkerStore.Close)
	lab.fixture.Gateway.DatabaseDSN = dsns["gateway"]
	return lab
}

func buildProductDB(t *testing.T, ctx context.Context, db *pgx.Conn, dsn string) map[string]string {
	t.Helper()
	_, err := db.Exec(ctx, testkit.PostgresInstallSQL(t, "../../../db", "codename_test"))
	requireNoError(t, err)
	for _, path := range mustBuild(filepath.Glob("../../../db/migrations/*.sql")) {
		sql := string(mustBuild(os.ReadFile(path)))
		up, _, _ := strings.Cut(sql, "-- +goose Down")
		for _, statement := range testkit.PostgresMigrationStatements(up) {
			_, err := db.Exec(ctx, statement)
			if err != nil {
				t.Fatalf("migration %s: %v", filepath.Base(path), err)
			}
		}
	}
	result := make(map[string]string)
	for _, role := range []string{"worker", "signer", "gateway"} {
		password := rand.Text()
		login := pgx.Identifier{"runbuild_" + role}.Sanitize()
		_, err := db.Exec(ctx, "CREATE ROLE "+login+" LOGIN NOINHERIT PASSWORD '"+password+"'; GRANT codename_"+role+" TO "+login+" WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE codename_test TO "+login)
		requireNoError(t, err)
		address := mustBuild(url.Parse(dsn))
		address.User = url.UserPassword("runbuild_"+role, password)
		result[role] = address.String()
	}
	return result
}

func (l buildProductLab) seedApproval(t *testing.T, ctx context.Context, registry string) {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := l.db.Exec(ctx, query, args...)
		requireNoError(t, err)
	}
	scope := l.job.Scope
	inst, org, project, env := scope.InstallationID.String(), scope.OrganizationID.String(), scope.ProjectID.String(), scope.EnvironmentID.String()
	ids := func(n byte) string { return runBuildID(n).String() }
	exec("INSERT INTO codename.installations (id,access_profile,isolation_profile,management_origin,issuance_locked) VALUES($1,'local','standard','https://example.test',false)", inst)
	exec("INSERT INTO codename.organizations(id,installation_id,name) VALUES($1,$2,'runbuild')", org, inst)
	exec("INSERT INTO codename.installation_owners VALUES($1,$2)", inst, org)
	exec("INSERT INTO codename.projects(org_id,id,name) VALUES($1,$2,'project')", org, project)
	exec("INSERT INTO codename.environments(org_id,project_id,id,name) VALUES($1,$2,$3,'prod')", org, project, env)
	exec(`INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode)
VALUES ($1,$2,'PUSH','file'),($1,$3,'APP','file'),($1,$4,'WEBHOOK','file')`, org, ids(13), ids(14), ids(15))
	exec(`INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose)
VALUES ($1,$2,$3,1,'registry-push'),($1,$4,$5,1,'source-key'),($1,$6,$7,1,'webhook')`, org, ids(13), ids(8), ids(14), ids(10), ids(15), ids(16))
	exec(`INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,private_key_version_id,webhook_secret_version_id)
VALUES ($1,$2,'github','1','12','34','main',$3,$4)`, org, ids(9), ids(10), ids(16))
	exec(`INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository,push_version_id)
VALUES ($1,$2,'registry',$3,'fixture/gc',$4)`, org, ids(7), registry, ids(8))
	exec(`INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec,source_id,registry_id)
VALUES($1,$2,$3,$4,'patched-app',sha256('spec'),$5,$6,$7)`, org, project, env, ids(5),
		`{"Source":{"Git":{"URL":"https://github.com/example/approved","Context":"service"}},"Build":{"Dockerfile":"Containerfile","Strategy":"dockerfile","Target":"fixture"}}`, ids(9), ids(7))
	exec(`INSERT INTO codename.servers(org_id,id,name,roles,network_provider)
VALUES($1,$2,'builder','{builder}','byo')`, org, ids(12))
	exec(`INSERT INTO codename.build_pools (org_id,id,name,architecture,max_concurrent) VALUES($1,$2,'builder','amd64',1)`, org, ids(11))
	exec(`INSERT INTO codename.build_pool_members (org_id,pool_id,server_id) VALUES($1,$2,$3)`, org, ids(11), ids(12))
	exec(`INSERT INTO codename.trigger_observations (org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
VALUES ($1,$2,$3,'refs/heads/main',1,$4,now())`, org, ids(17), ids(9), l.job.Source.Git.Revision.Commit)
	review, err := json.Marshal([]any{map[string]any{"Intent": map[string]any{"Source": l.job.Source}}})
	requireNoError(t, err)
	exec(`INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES($1,$2,$3,$4,$5,'trigger','planAppDeploy','Application',$6,sha256('input'),sha256('diff'),sha256('plan'),'{}',$7,1,1,1,'change','rebuild',1,'Applied',now()+interval '15 minutes')`,
		org, ids(18), project, env, ids(19), ids(5), review)
	exec(`INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,
authority,authority_ref,trigger_ref,trust_generation,policy_generation)
VALUES($1,$2,$3,$4,$5,sha256('plan'),$6,'Application',$7,'planAppDeploy','environment','github-trigger',$8,$8,1,1)`, org, ids(6), project, env, ids(18), ids(19), ids(5), ids(17))
	exec(`INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority)
VALUES($1,$2,1,$3,$4,sha256('plan'),'github-trigger')`, org, ids(6), ids(5), ids(19))
}

func (l buildProductLab) seedRegistryMaterial(t *testing.T, ctx context.Context) *secrets.StorageKeyring {
	t.Helper()
	master, masterKey, err := secrets.GenerateMasterKey()
	requireNoError(t, err)
	defer masterKey.Destroy()
	purpose := ports.SecretPurpose("registry-push")
	recipient, ciphertext, err := secrets.GenerateStorageKey(master, purpose)
	requireNoError(t, err)
	public := mustBuild(secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient}))
	keys := mustBuild(public.Unlock(masterKey, map[ports.SecretPurpose][]secrets.Ciphertext{purpose: {ciphertext}}))
	scope := l.job.Scope
	scope.ProjectID, scope.EnvironmentID = work.ID{}, work.ID{}
	value := secretvalue.New([]byte("fixture-registry-push-canary"))
	defer value.Destroy()
	mac := secretvalue.New(bytes.Repeat([]byte{4}, 32))
	defer mac.Destroy()
	sealed := mustBuild(secrets.SealApprovedVersionStage(keys, mac, ports.SecretStageIntent{
		Plan: ports.ChangePlan{Scope: scope}, Version: ports.SecretVersionRef{SecretID: runBuildID(13), VersionID: runBuildID(8), Purpose: purpose},
	}, value))
	_, err = l.db.Exec(ctx, `INSERT INTO codename.secret_payloads(org_id,version_id,key_id,ciphertext,purpose)
VALUES ($1,$2,$3,$4,'registry-push')`, scope.OrganizationID.String(), runBuildID(8).String(), sealed.Payload.KeyID, sealed.Payload.Data)
	requireNoError(t, err)
	return keys
}

func (l *buildProductLab) configureNode(t *testing.T, ctx context.Context, docker dockerLab) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey, err := pki.CreateRoot(now.Add(-time.Hour), 3*time.Hour)
	requireNoError(t, err)
	root := mustBuild(x509.ParseCertificate(ca))
	issuer := mustBuild(pki.New(ca, caKey))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	serving, servingKey, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	requireNoError(t, err)
	seal := []byte("AGE-SECRET-KEY-1QQQSYQCYQ5RQWZQFPG9SCRGWPUGPZYSNZS23V9CCRYDPK8QARC0SWRYDWG")
	defer clear(seal)
	sealPub := mustBuild(hex.DecodeString("8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f"))
	key := productBuildKey(signing)
	inst, org := l.job.Scope.InstallationID, l.job.Ref.Organization
	target, node := runBuildID(20), runBuildID(21)
	certificate, _, err := issuer.Issue(ports.PeerIdentity{InstallationID: inst, OrganizationID: org, TargetID: target, AgentID: node},
		1, 1, [32]byte(public), now.Add(-time.Minute), now.Add(time.Hour))
	requireNoError(t, err)
	leaf := mustBuild(x509.ParseCertificates(certificate.ChainDER))[0]
	l.seedNodeSQL(t, ctx, org, target, node, inst, public, sealPub, key, leaf, certificate.ChainDER)
	dir := t.TempDir()
	write := func(name string, bytes []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		requireNoError(t, os.WriteFile(path, bytes, 0o600))
		return path
	}
	nodeFile := write("agent.pem", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...))
	nodeKey := write("agent.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustBuild(x509.MarshalPKCS8PrivateKey(private))}))
	rootFile := write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
	leafServer := &x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	tlsCert := mustBuild(x509.CreateCertificate(rand.Reader, leafServer, root, serving, caKey))
	roots := x509.NewCertPool()
	roots.AddCert(root)
	l.fixture.Gateway = cp.GatewayConfig{Installation: inst, ListenAddress: "127.0.0.1:0", TLS: tls.Certificate{Certificate: [][]byte{tlsCert, root.Raw}, PrivateKey: servingKey},
		ClientCA: roots, Compatibility: agentwire.DockerCompatibility(), Actions: cp.BuilderGatewayActions()}
	l.fixture.Key, l.fixture.KeyID, l.fixture.NodeCA, l.fixture.Worker = key, "runbuild-key", root.Raw, runBuildID(23)
	artifacts := t.TempDir()
	requireNoError(t, os.Chmod(artifacts, 0o700))
	l.runtime = agent.RuntimeConfig{Role: work.RoleBuilder, Installation: inst, Target: work.TargetRef{Kind: work.RuntimeDocker, TargetID: target, AgentID: node},
		DockerSocket: dockerSocket, JournalPath: filepath.Join(dir, "journal.db"), Builder: &agent.BuilderRuntimeConfig{
			DockerPath: dockerPath, ArtifactDir: artifacts, ResourcePrefix: cacheFixturePrefix(t, docker, "cn-build"),
			SealingKeyFile: write("seal.key", seal), SealingPublicKey: hex.EncodeToString(sealPub),
			Egress: buildkit.EgressConfig{DNS: netip.MustParseAddr("1.1.1.1"), Protected: []netip.Prefix{netip.MustParsePrefix("1.0.0.1/32")}},
		}}
	signingPub := key.PublicKey()
	l.session = agent.RuntimeSession{Organization: org, EnrollmentGeneration: 1, TrustGeneration: 1, CertificateFile: nodeFile, KeyFile: nodeKey,
		RootFile: rootFile, RootFingerprint: hex.EncodeToString(sha256Bytes(root.Raw)), CPKeyID: l.fixture.KeyID,
		CPPublicKey: hex.EncodeToString(signingPub[:]), KeyID: hex.EncodeToString(sha256Bytes(public)), Version: "0.1.0"}
}

func (l buildProductLab) seedNodeSQL(t *testing.T, ctx context.Context, org, target, node, installation work.ID, public, seal []byte,
	key productBuildKey, leaf *x509.Certificate, chain []byte) {
	t.Helper()
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := l.db.Exec(ctx, query, args...)
		requireNoError(t, err)
	}
	exec("INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES($1,$2,'docker',$3)", org.String(), target.String(), runBuildID(12).String())
	exec(`INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
enrollment_generation,trust_generation,approved_at) VALUES($1,$2,$3,'{builder}',sha256($4),$5,1,1,now())`, org.String(), node.String(), target.String(), public, seal)
	exec(`INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key) VALUES($1,$2,1,sha256($3),$3)`, org.String(), node.String(), seal)
	exec(`INSERT INTO codename.agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,
certificate_chain_der,issued_at,expires_at) VALUES($1,$2,$3,1,1,$4,$5,$6)`, org.String(), node.String(), leaf.SerialNumber.Bytes(), chain, leaf.NotBefore, leaf.NotAfter)
	pub := key.PublicKey()
	exec(`INSERT INTO codename.trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES($1,'runbuild-key','work-signing',1,$2,now()-interval '1 minute',now()+interval '1 hour')`, installation.String(), pub[:])
}

func (l buildProductLab) assertReceipt(t *testing.T, ctx context.Context, artifact work.ID) {
	t.Helper()
	if artifact != l.job.Artifact {
		t.Fatalf("build completed without the independently verified artifact: %s", artifact)
	}
	var builds, deliveries int
	var leaked bool
	requireNoError(t, l.db.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE i.authorized_action='RunBuild'), count(*) FILTER (WHERE i.authorized_action='DeliverSecret'),
       coalesce(bool_or(position('fixture-registry-push-canary'::bytea IN i.canonical_input)>0 OR
           position('ghs_fixture'::bytea IN i.canonical_input)>0 OR position('jwt.fixture'::bytea IN i.canonical_input)>0),false)
FROM codename.builder_terminal_receipts t
JOIN codename.step_signing_intents i USING(org_id,operation_id,step_no,sequence_no)
WHERE t.phase='Completed'`).Scan(&builds, &deliveries, &leaked))
	if builds != 1 || deliveries != 4 || leaked {
		t.Fatalf("verified build receipts %d, delivery receipts %d, cleartext present %v", builds, deliveries, leaked)
	}
}

func mustBuild[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func sha256Bytes(value []byte) []byte { sum := sha256.Sum256(value); return sum[:] }
