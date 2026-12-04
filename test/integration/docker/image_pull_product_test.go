//go:build integration

package docker_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

func TestR4ProductPrivateImagePull(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	t.Setenv("GOFLAGS", strings.TrimSpace(os.Getenv("GOFLAGS")+" -tags=registry_pull_fixture"))
	t.Run("registry_failure", func(t *testing.T) { testR4ProductPrivateImagePull(t, pullRegistryFailure) })
	t.Run("agent_restart_after_delivery", func(t *testing.T) { testR4ProductPrivateImagePull(t, pullAgentRestart) })
	t.Run("certificate_renewal_after_delivery", func(t *testing.T) { testR4ProductPrivateImagePull(t, pullCertificateRenewal) })
}

type privatePullDisruption int

const (
	pullRegistryFailure privatePullDisruption = iota
	pullAgentRestart
	pullCertificateRenewal
)

func testR4ProductPrivateImagePull(t *testing.T, disruption privatePullDisruption) {
	t.Helper()
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{
		Prefix: testkit.DinDRunPrefix(t, "privateproduct"), UnixSocket: true, SingleNode: true,
	})
	lab := labs[0]
	target := newNode(t, ctx, lab, 0)
	registryLab := lab.TLSRegistry(t, ctx)
	const basicUser = "product-pull"
	password := must((id.Random{}).New()).String()
	credential := basicUser + ":" + password
	relay := redirectingRegistry(t, registryLab, credential)
	host, port, endpoint := relay.address()
	registry := net.JoinHostPort(host, port)
	repository := registry + "/fixture/private"
	fixture := loadFixtureNodes(t, ctx, []node{target}, lab.ImageID, &container.HealthConfig{
		Test:     []string{"CMD", "/bin/wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"},
		Interval: time.Second, Timeout: time.Second, Retries: 3,
	})
	engine := target.engine
	digest := publishPrivateFixture(t, ctx, engine, registryLab.NestedHost+"/fixture/private", registryLab.PushToken, fixture)
	// The restart under test is explicit. A certificate already due for renewal
	// can replace the lease's session before the first delivery is acknowledged.
	_, dsn := testkit.Postgres(t)
	f := r2SetupDatabase(t, ctx, root, fixture, dsn, time.Minute)
	f.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	f.removeSeedR4Slot()
	f.seedPullCredential(registry, credential)
	if disruption == pullCertificateRenewal {
		// The renewal window starts after the first delivery has been acknowledged.
		f.replacePeerCertificate(f.seededPeer(), -20*time.Second, 70*time.Second)
	}
	f.write("registry-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: relay.origin.Certificate().Raw}), 0o644)
	t.Setenv("SSL_CERT_FILE", filepath.Join(f.root, "registry-ca.pem"))
	f.configurePullAgent()
	startAgent := func(log string) func() {
		return f.startPullAgent(strings.TrimPrefix(engine.DaemonHost(), "unix://"), registry+"="+endpoint.String(), log)
	}
	stop := startAgent("agent.log")
	initialSession := f.waitForPullSession("")
	api, intake, key := f.startR4RESTAt("https://"+registry, digest)
	app := api.declareApplicationWithImage("r4-private-registry", repository+":fixture", 0)
	wantActions := "DeliverSecret:Completed,EnsureRevision:Rejected,DeliverSecret:Completed,EnsureRevision:Completed"
	if disruption != pullRegistryFailure {
		// Keep the initial lease for approval while delaying the first delivery.
		stop()
		wantActions = "DeliverSecret:Completed,DeliverSecret:Completed,EnsureRevision:Completed"
	} else {
		relay.mode.Store(unavailableOnce)
	}
	op, revision := api.deploy(app, intake, key, digest)
	operation := work.ID(op.Metadata.Uid).String()
	if disruption != pullRegistryFailure {
		f.replacePullSessionAfterDelivery(operation, initialSession, startAgent, disruption)
	}
	f.waitR4Rollout(operation)
	f.assertPrivatePullReceipts(operation, wantActions)
	items := must(engine.ContainerList(ctx, client.ContainerListOptions{All: true,
		Filters: client.Filters{}.Add("label", "codename.example/installation")})).Items
	if len(items) != 1 || items[0].State != container.StateRunning ||
		items[0].Labels["codename.example/revision"] != revision.String() || !strings.Contains(items[0].Image, digest.String()) {
		t.Fatal("the approved private digest did not start the target revision")
	}
	if relay.basicPulls.Load() == 0 {
		t.Fatal("the approved private pull did not send Basic credentials")
	}
	f.assertPullCredentialRedacted(credential, password)
	path := r4RESTEnv + "/applications/" + work.ID(app.Metadata.Uid).String()
	api.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	var problem server.Problem
	api.call(http.MethodPost, path+"/restart/plan", r2Config{"baseGeneration": app.Metadata.Generation}, "", http.StatusUnprocessableEntity, &problem)
	if problem.Code != "E-RUN-002" {
		t.Fatal("a private restart plan was accepted without a registry pull approval")
	}
}

func (f *r2Fixture) assertPullCredentialRedacted(values ...string) {
	f.t.Helper()
	var forms []string
	for _, value := range values {
		raw := []byte(value)
		forms = append(forms, value, base64.StdEncoding.EncodeToString(raw), base64.URLEncoding.EncodeToString(raw),
			base64.RawStdEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw))
	}
	checkLog := func(role, log string) {
		f.t.Helper()
		for _, form := range forms {
			if strings.Contains(log, form) {
				f.t.Fatalf("%s logged a registry credential", role)
			}
		}
	}
	for _, path := range must(filepath.Glob(filepath.Join(f.root, "agent*.log"))) {
		checkLog(filepath.Base(path), f.source(path))
	}
	for role, container := range f.roles {
		checkLog(role, f.docker("logs", container))
		f.t.Logf("%s: Basic pull credential and encoded forms absent", role)
	}
	f.t.Log("agent: Basic pull credential and encoded forms absent")
}

func (f *r2Fixture) seedPullCredential(host, password string) {
	f.t.Helper()
	const secret = "00000000-0000-4000-8000-000000000510"
	const version = "00000000-0000-4000-8000-000000000511"
	const purpose ports.SecretPurpose = "registry-pull"
	identity, master, err := secrets.GenerateMasterKey()
	check(f.t, err)
	defer master.Destroy()
	recipient, wrapped, err := secrets.GenerateStorageKey(identity, purpose)
	check(f.t, err)
	keyID := must(secrets.StorageKeyID(recipient))
	public := must(secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient}))
	keys := must(public.Unlock(master, map[ports.SecretPurpose][]secrets.Ciphertext{purpose: {wrapped}}))
	scope := model.ScopeRef{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org)}
	plain := secretvalue.New([]byte(password))
	defer plain.Destroy()
	mac := secretvalue.New(bytes.Repeat([]byte{4}, 32))
	defer mac.Destroy()
	sealed := must(secrets.SealApprovedVersionStage(keys, mac, ports.SecretStageIntent{
		Plan: ports.ChangePlan{Scope: scope}, Version: ports.SecretVersionRef{
			SecretID: r2ID(secret), VersionID: r2ID(version), Purpose: purpose,
		},
	}, plain))
	f.sql("INSERT INTO secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'REGISTRY_PULL_FIXTURE','file')", r2Org, secret)
	f.sql("INSERT INTO secret_versions(org_id,id,secret_id,version_no,purpose) VALUES ($1,$2,$3,1,'registry-pull')", r2Org, version, secret)
	f.sql("INSERT INTO secret_payloads(org_id,version_id,key_id,ciphertext,purpose) VALUES ($1,$2,$3,$4,'registry-pull')",
		r2Org, version, sealed.Payload.KeyID, sealed.Payload.Data)
	f.sql("UPDATE registry_accounts SET origin=$1,repository='fixture/private',pull_version_id=$2 WHERE org_id=$3", "https://"+host, version, r2Org)
	f.write("pull-keys.json", must(bootstrap.MarshalSecretKeyManifest([]secrets.WrappedStorageKey{{
		Purpose: purpose, KeyID: keyID, Wrapped: wrapped, State: secrets.StorageKeyActive,
	}})), 0o400)
	check(f.t, master.Reveal(func(raw []byte) error {
		f.write("pull-master", raw, 0o400)
		return nil
	}))
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		"21001", "/lab/pull-master", "/lab/pull-keys.json")
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, []string{
		"-v", f.root + "/pull-master:/pull-master:ro", "-v", f.root + "/pull-keys.json:/pull-keys.json:ro",
		"-e", "CODENAME_SECRET_MASTER_KEY_FILE=/pull-master", "-e", "CODENAME_SECRET_KEYS_FILE=/pull-keys.json",
	})
}

func (f *r2Fixture) configurePullAgent() {
	f.t.Helper()
	key := must(ecdh.X25519().GenerateKey(rand.Reader))
	scalar := key.Bytes()
	defer clear(scalar)
	f.sql("UPDATE agent_sealing_keys SET key_id=sha256($1),public_key=$1 WHERE org_id=$2 AND agent_id=$3",
		key.PublicKey().Bytes(), r2Org, r2Agent)
	dir := filepath.Join(f.root, "pull-return")
	f.mkdir("pull-return", 0o700)
	f.write("pull-return/current.json", must(json.Marshal(r2Config{
		"EnrollmentGeneration": 2, "SealingKey": scalar, "Certificate": []byte(f.source(filepath.Join(f.root, "node.pem"))),
	})), 0o600)
	session := r2Config{"InstallationID": r2Installation, "OrganizationID": r2Org, "AgentID": r2Agent, "TargetID": r2Target,
		"Certificate": filepath.Join(f.root, "node.pem"), "Identity": filepath.Join(f.root, "node.key"), "CA": filepath.Join(f.root, "ca.pem"),
		"CAFingerprint": f.caDigest.String(), "Journal": filepath.Join(f.root, "journal.db"), "EnrollmentGeneration": 1,
		"TrustGeneration": 1, "SigningKeyID": "work-test",
		"SigningPublicKey": hex.EncodeToString(ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)),
		"ReturnDirectory":  dir, "EnrollmentAddress": "https://" + f.enrollment,
	}
	f.write("pull-session.json", must(json.Marshal(session)), 0o600)
}

func (f *r2Fixture) startPullAgent(socket, registryFixture, log string) func() {
	f.t.Helper()
	return f.runAgent(filepath.Join(f.root, "pull-session.json"), r2Config{"role": "workload", "runtime": "docker",
		"installationId": r2Installation, "targetId": r2Target, "agentId": r2Agent, "dockerSocket": socket},
		filepath.Join(f.root, log), "CODENAME_TEST_REGISTRY_ENDPOINT="+registryFixture)
}

func (f *r2Fixture) waitForPullSession(previous string) string {
	f.t.Helper()
	var session string
	f.wait("the Docker agent has a new workload session and lease", func() bool {
		f.query(`SELECT coalesce((SELECT active_session_id::text FROM agent_progress_checkpoints
WHERE agent_id=$1 AND docker_workload_lease_until>statement_timestamp()),'')`, &session, r2Agent)
		return session != "" && session != previous
	})
	return session
}

func (f *r2Fixture) replacePullSessionAfterDelivery(operation, initialSession string, startAgent func(string) func(),
	disruption privatePullDisruption) {
	f.t.Helper()
	defer func() {
		if f.t.Failed() {
			var receipts, progress, renewals string
			f.query(`SELECT coalesce(string_agg(format('%s/%s/%s/%s',step_no,phase,result_code,report_counter),','),'')
FROM work_receipts WHERE operation_id=$1`, &receipts, operation)
			f.query(`SELECT format('%s/%s/%s',active_session_id,counter,observed_at) FROM agent_progress_checkpoints WHERE agent_id=$1`, &progress, r2Agent)
			f.query(`SELECT coalesce(string_agg(safe_fields->>'event',',' ORDER BY id),'') FROM audit_events WHERE action='agent.certificate.renewal'`, &renewals)
			f.t.Logf("private pull receipts (step/phase/code/counter)=%s checkpoint (session/counter/time)=%s certificate renewal=%s", receipts, progress, renewals)
		}
	}()
	var delivery uint32
	f.wait("signer issued the initial private pull delivery", func() bool {
		f.query(`SELECT coalesce(min(step_no),0) FROM step_signing_intents JOIN signed_envelopes USING (org_id,operation_id,step_no,sequence_no)
WHERE operation_id=$1 AND authorized_action='DeliverSecret'`, &delivery, operation)
		return delivery != 0
	})
	logical, isDelivery, isPull := work.DockerPullStep(work.StepNumber(delivery))
	if !isPull || !isDelivery || work.DockerPullRetry(work.StepNumber(delivery)) {
		f.t.Fatal("the first signed work is outside the initial private pull pair")
	}

	// Pause rollouts while the worker continues to commit receipts from the gateway.
	store := must(postgres.OpenWorker(f.ctx, f.dsns["worker"], r2ID(r2Installation), 2, postgres.DefaultLeaseTTL))
	defer store.Close()
	resume := must(queue.PauseDefaultForIntegration(f.ctx, store.QueuePool()))
	paused := true
	defer func() {
		if paused {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 5*time.Second)
			defer cancel()
			check(f.t, resume(ctx))
		}
	}()

	stop := startAgent("agent-before-restart.log")
	original := f.waitForPullSession(initialSession)
	f.wait("signer acknowledged delivery on the original session", func() bool {
		actual := f.acknowledgedPullSession(operation, work.StepNumber(delivery))
		if actual != "" && actual != original {
			f.t.Fatalf("first delivery acknowledged on session %s; wanted %s", actual, original)
		}
		return actual == original
	})
	f.assertPrivatePullReceipts(operation, "DeliverSecret:Completed")
	switch disruption {
	case pullAgentRestart:
		stop()
		startAgent("agent-after-restart.log")
	case pullCertificateRenewal:
		f.waitWithin(time.Minute, "automatic certificate rotation after original delivery", func() bool {
			var activated bool
			f.query(`SELECT EXISTS (SELECT FROM audit_events WHERE action='agent.certificate.renewal'
AND safe_fields->>'event'='activated')`, &activated)
			return activated
		})
	case pullRegistryFailure:
		f.t.Fatal("registry failure does not replace the pull session")
	}
	successor := f.waitForPullSession(original)
	f.assertPrivatePullReceipts(operation, "DeliverSecret:Completed")
	check(f.t, resume(f.ctx))
	paused = false
	retryDelivery, retryEnsure := work.DockerPullSteps(logical, true)
	f.waitWithin(45*time.Second, "replacement delivery and pull acknowledged on the new session", func() bool {
		return f.acknowledgedPullSession(operation, retryDelivery) == successor &&
			f.acknowledgedPullSession(operation, retryEnsure) == successor
	})
}

func (f *r2Fixture) acknowledgedPullSession(operation string, step work.StepNumber) string {
	f.t.Helper()
	var signingBytes, signature []byte
	check(f.t, f.admin.QueryRow(f.ctx, `SELECT proof.signing_bytes, proof.signature FROM (SELECT 1) AS result
LEFT JOIN LATERAL (SELECT r.report_signing_bytes, r.report_signature FROM work_receipts r
JOIN agent_progress_checkpoints c USING (org_id,agent_id)
WHERE r.operation_id=$1 AND r.step_no=$2 AND r.phase='Completed' AND r.result_code IS NULL
  AND c.counter>=r.report_counter) AS proof(signing_bytes,signature) ON true`, operation, uint32(step)).Scan(&signingBytes, &signature))
	if len(signingBytes) == 0 {
		return ""
	}
	if !ed25519.Verify(f.nodeKey.Public().(ed25519.PublicKey), signingBytes, signature) {
		f.t.Fatal("private pull receipt has an invalid node signature")
	}
	report := must(agentwire.DecodeCommittedReceipt(signingBytes, signature))
	return report.GetReportProof().GetSessionId()
}

func (f *r2Fixture) assertPrivatePullReceipts(operation, want string) {
	f.t.Helper()
	var completed string
	f.query(`SELECT coalesce(string_agg(i.authorized_action||':'||coalesce(r.phase,'Pending'), ',' ORDER BY i.step_no),'')
FROM approved_registry_pulls p JOIN step_signing_intents i USING (org_id,operation_id)
JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
LEFT JOIN work_receipts r ON (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(e.org_id,e.operation_id,e.step_no,e.sequence_no)
  AND (r.phase='Completed' AND r.result_code IS NULL OR r.phase='Rejected' AND r.result_code='E-RUN-002')
WHERE p.operation_id=$1 AND i.authorized_action IN ('EnsureRevision','DeliverSecret')`, &completed, operation)
	if completed != want {
		f.t.Fatalf("signed private pull actions: got %q, want %q", completed, want)
	}
}
