//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const r4WebhookVersion = "00000000-0000-4000-8000-0000000000fd"

func TestR4ProductWorkerRegistersPeriodicJobs(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	root := buildR2Binaries(t, "../../../cmd/codename-server")
	f := r2Setup(t, t.Context(), root, work.Digest{0x51})
	f.seedR4ProductRelease()

	key := must(rsa.GenerateKey(rand.Reader, 2048))
	f.write("github.pem", r2PEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), 0o400)
	f.write("registry.token", []byte(rand.Text()), 0o400)
	hookSecret := []byte(rand.Text())
	defer clear(hookSecret)
	f.write("github-hook", hookSecret, 0o400)
	f.seedR4GitHubDeliveries(hookSecret)
	f.docker("run", "--rm", "--network", "none", "-v", root+":/lab", "--entrypoint", "/bin/chown",
		roleImage, "21001", "/lab/github.pem", "/lab/registry.token", "/lab/github-hook")
	f.startRolesWithWorker(r2Config{
		"ReleaseRollouts": true,
		"GitHub": r2Config{
			"Organization": r2Org, "AppID": "1", "PrivateKeyVersion": "00000000-0000-4000-8000-0000000000fb",
			"PrivateKeyFile": "/github.pem", "Intake": r2Endpoint("/sockets/supply.sock", 21003),
			"WebhookSecrets": []r2Config{{"Version": r4WebhookVersion, "File": "/github-hook"}},
		},
		"RegistryGC": r2Config{"Organization": r2Org, "Registry": "00000000-0000-4000-8000-0000000000e1",
			"Origin": "https://example.invalid", "Repository": "cn-r3a-fixture", "CredentialFile": "/registry.token"},
	}, []string{"-v", root + "/github.pem:/github.pem:ro", "-v", root + "/registry.token:/registry.token:ro",
		"-v", root + "/github-hook:/github-hook:ro"})

	f.publish()
	f.wait("signer signature and worker proposal", func() bool {
		var signed int
		f.query("SELECT count(*) FROM signed_envelopes", &signed)
		return signed == 1
	})
	var checkpoints int
	f.query("SELECT count(*) FROM domain_events WHERE event_type='example.codename.release.checkpoint'", &checkpoints)
	if checkpoints < 2 {
		t.Fatalf("release worker did not start and persist its initial command: checkpoints=%d", checkpoints)
	}
	f.assertR4PeriodicJobs()
	var verified int
	f.query("SELECT count(*) FROM webhook_deliveries WHERE verified", &verified)
	var expired int
	f.query("SELECT count(*) FROM webhook_deliveries WHERE processed_at < now() - interval '7 days'", &expired)
	if verified != 1 || expired != 0 {
		t.Fatalf("webhook processing and retention effects: verified=%d expired=%d", verified, expired)
	}
}

func TestR4ProductRecordsVerifiedPrepareReceipt(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	f := r2Setup(t, t.Context(), buildR2Binaries(t, "../../../cmd/codename-server"), work.Digest{0x51})
	f.seedR4ProductRelease()
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	f.publish()

	f.sendR4PrepareReceipts()
	f.wait("verified workload evidence and continuation", func() bool {
		var evidence, deliveries int
		f.query("SELECT count(*) FROM rollout_workload_evidence WHERE operation_id=$1 AND step_no=0", &evidence, r2Operation)
		f.query(`SELECT count(*) FROM codename_queue.river_job WHERE kind='operation.step'
AND args->>'operation_id'=$1 AND (args->>'step_no')::int=1`, &deliveries, r2Operation)
		return evidence == 1 && deliveries == 1
	})
	var checkpoints, prepared, phaseRows, completed int
	f.query(`SELECT count(*) FROM domain_events WHERE event_type='example.codename.release.checkpoint'`, &checkpoints)
	f.query(`SELECT count(*) FROM (
    SELECT payload FROM domain_events WHERE event_type='example.codename.release.checkpoint'
      AND source='application/' || $1 ORDER BY occurred_at DESC, id DESC LIMIT 1
) AS latest WHERE payload #> '{Run,Results,0,Token,Phase}' = '1'::jsonb`, &prepared, r2App)
	f.query("SELECT count(*) FROM release_target_states WHERE release_id=$1 AND phase='Prepare'", &phaseRows, r2Operation)
	f.query("SELECT count(*) FROM operation_steps WHERE operation_id=$1 AND completed_at IS NOT NULL", &completed, r2Operation)
	if prepared != 1 || phaseRows != 1 || completed != 1 {
		var state string
		f.query(`SELECT jsonb_agg(jsonb_build_object('current', payload #> '{Run,Current,Token}', 'results', payload #> '{Run,Results}')
ORDER BY occurred_at)::text FROM domain_events WHERE event_type='example.codename.release.checkpoint'`, &state)
		t.Fatalf("검증된 준비 영수증의 결과 불일치: checkpoints=%d prepared=%d targets=%d completed=%d state=%s",
			checkpoints, prepared, phaseRows, completed, state)
	}
	// The contrast to TestR4ProductWorkerRegistersPeriodicJobs: this worker has no GitHub or RegistryGC configuration.
	f.assertNoR4PeriodicJobs()
}

func (f *r2Fixture) sendR4PrepareReceipts() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 20*time.Second)
	defer cancel()
	stream, checkpoint, head := f.authenticatedStream(ctx)
	defer func() { _ = stream.CloseRequest(); _ = stream.CloseResponse() }()
	key := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	proof := func(sequence, counter uint64) *agentwire.ReportProof {
		return &agentwire.ReportProof{AgentId: r2Agent, SessionId: checkpoint.SessionId, SessionChallenge: checkpoint.SessionChallenge,
			KeyId: hex.EncodeToString(key[:]), ReportSequence: sequence, JournalCounter: counter}
	}
	heartbeat := &agentwire.Heartbeat{SessionId: checkpoint.SessionId, Sequence: 1, TrustGeneration: 1, EnrollmentGeneration: 2,
		SentAt: agentwire.Timestamp(time.Now()), Writable: true, ReportProof: proof(1, head.Counter)}
	heartbeat.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(heartbeat)))
	check(f.t, stream.Send(heartbeat))
	_, err := receiveAgent[*agentwire.SessionLease](stream)
	check(f.t, err)
	envelope, err := receiveAgent[*agentwire.SignedEnvelope](stream)
	check(f.t, err)

	receipt := &agentwire.Receipt{OperationId: envelope.OperationId, AgentId: r2Agent, TargetId: r2Target,
		Step: envelope.Step, Sequence: envelope.Sequence, Attempt: envelope.Attempt, WorkDigest: envelope.WorkDigest,
		TrustGeneration: envelope.TrustGeneration, EnrollmentGeneration: envelope.EnrollmentGeneration, LeaseFence: envelope.LeaseFence,
		ResourceGeneration: envelope.ResourceGeneration, ResourceFence: envelope.ResourceFence,
		ReceiptPhase: agentwire.Accepted}
	send := func(counter uint64) {
		receipt.ReportProof = proof(counter, counter)
		receipt.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(receipt)))
		check(f.t, stream.Send(receipt))
		_, err := receiveAgent[*agentwire.ReceiptAck](stream)
		check(f.t, err)
	}
	send(head.Counter + 1)
	receipt.ReceiptPhase = agentwire.Completed
	receipt.ObservedGeneration = envelope.ResourceGeneration
	receipt.ResourceIds = []string{envelope.ResourceId}
	send(head.Counter + 2)
	observation := r4ReadyWorkloadObservation(envelope)
	observation.Sequence = head.Counter + 3
	observation.ReportProof = proof(observation.Sequence, head.Counter+2)
	observation.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(observation)))
	check(f.t, stream.Send(observation))
	// Keep the authenticated session open until the worker checks the agent's session proof.
	f.wait("candidate workload evidence persisted", func() bool {
		var evidence int
		f.query("SELECT count(*) FROM rollout_workload_evidence WHERE operation_id=$1", &evidence, r2Operation)
		return evidence == 1
	})
}

func r4ReadyWorkloadObservation(envelope *agentwire.SignedEnvelope) *agentwire.Observation {
	input := envelope.GetInput().GetEnsureRevision()
	ref := work.ResourceRef{ID: r2ID(envelope.ResourceId), Generation: work.Generation(envelope.ResourceGeneration),
		Fence: work.ResourceFence(envelope.ResourceFence)}
	revision := r2ID(input.RevisionId)
	applied := runtime.AppliedResource{RevisionID: revision, Generation: ref.Generation,
		OperationID: r2ID(envelope.OperationId), Step: work.StepNumber(envelope.Step), WorkDigest: work.Digest(envelope.WorkDigest),
		RestartOrdinal: input.RestartOrdinal}
	return agentwire.RuntimeObservation(ref, runtime.Observation{
		Resource: ref, Ready: true, RevisionID: revision, Conditions: []work.ResourceCondition{work.ResourceReady},
		Docker: []runtime.DockerReplica{{Resource: ref, RevisionID: revision, RestartOrdinal: input.RestartOrdinal,
			Running: true, ImageDigest: work.Digest(input.Image.Digest), SpecDigest: work.Digest{1}}},
	}, applied)
}

func (f *r2Fixture) seedR4ProductRelease() {
	f.t.Helper()
	const release = r2Operation
	f.sql(`INSERT INTO releases(org_id, project_id, environment_id, application_id, id, revision_id, phase)
SELECT org_id, project_id, environment_id, application_id, $1, id, 'Pending'
FROM revisions WHERE origin_operation_id=$2`, release, r2Operation)
	f.sql(`INSERT INTO release_placements(org_id, project_id, environment_id, application_id, release_id, placement_id)
SELECT org_id, project_id, environment_id, application_id, $1, id FROM placements WHERE application_id=$2`, release, r2App)
	// The shared QA seed predates the product resource kind spelling.
	f.sql(`UPDATE change_plans p SET subject_kind='Application'
FROM operations o WHERE (o.org_id,o.plan_id)=(p.org_id,p.id) AND o.id=$1`, r2Operation)
	f.sql("UPDATE operations SET release_id=$1, subject_kind='Application' WHERE id=$2", release, r2Operation)
}

func (f *r2Fixture) seedR4GitHubDeliveries(secret []byte) {
	f.t.Helper()
	const source = "00000000-0000-4000-8000-0000000000fe"
	const otherAppKey = "00000000-0000-4000-8000-0000000000fc"
	f.sql(`INSERT INTO secret_refs(org_id,id,secret_key,delivery_mode)
VALUES ($1,$2,'SOURCE_APP_KEY','file'),($1,$3,'SOURCE_WEBHOOK','file')`, r2Org, otherAppKey, r4WebhookVersion)
	f.sql(`INSERT INTO secret_versions(org_id,secret_id,id,version_no,purpose)
VALUES ($1,$2,$2,1,'source-key'),($1,$3,$3,1,'webhook')`, r2Org, otherAppKey, r4WebhookVersion)
	f.sql(`INSERT INTO source_connections(org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,
private_key_version_id,webhook_secret_version_id)
VALUES ($1,$2,'other-app','2','3','4','main',$3,$4)`, r2Org, source, otherAppKey, r4WebhookVersion)

	body := []byte("{}")
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	f.sql(`INSERT INTO webhook_deliveries(org_id,source_id,delivery_id,event_type,raw_body,signature_header)
VALUES ($1,$2,gen_random_uuid(),'ping',$3,$4)`, r2Org, source, body, signature)
	f.sql(`INSERT INTO webhook_deliveries(org_id,source_id,delivery_id,event_type,raw_body,signature_header,received_at,processed_at)
VALUES ($1,$2,gen_random_uuid(),'ping',$3,$4,now()-interval '9 days',now()-interval '8 days')`, r2Org, source, []byte("older"), signature)
	f.sql(`INSERT INTO dispatch_organizations(org_id,installation_id,next_check_at)
VALUES ($1,$2,now()) ON CONFLICT DO NOTHING`, r2Org, r2Installation)
}

// r4PeriodicKinds are the jobs that the worker schedules for itself when GitHub supply and registry collection are
// configured.
var r4PeriodicKinds = []string{"webhook.process", "github.poll", "registry.collect", "webhook.retention"}

// assertR4PeriodicJobs waits until the worker has scheduled each R4 periodic job itself, which River marks periodic,
// and completed it. No job of these kinds may fail.
func (f *r2Fixture) assertR4PeriodicJobs() {
	f.t.Helper()
	f.wait("four R4 periodic jobs scheduled by the worker and completed", func() bool {
		var failed string
		f.query(`SELECT coalesce(string_agg(kind || ' ' || state::text || ' ' || coalesce(errors::text, ''), '; '), '')
FROM codename_queue.river_job WHERE kind = ANY($1) AND (state = 'discarded' OR cardinality(errors) > 0)`, &failed, r4PeriodicKinds)
		if failed != "" {
			f.t.Fatalf("R4 periodic jobs failed: %s", failed)
		}
		var completed int
		f.query(`SELECT count(DISTINCT kind) FROM codename_queue.river_job
WHERE kind = ANY($1) AND metadata->>'periodic' = 'true' AND state = 'completed'`, &completed, r4PeriodicKinds)
		return completed == len(r4PeriodicKinds)
	})
}

// assertNoR4PeriodicJobs checks that a worker configured for neither GitHub supply nor registry collection schedules
// none of the R4 periodic jobs, once it has led the queue long enough to schedule those that run on start.
func (f *r2Fixture) assertNoR4PeriodicJobs() {
	f.t.Helper()
	f.wait("worker leading the queue for five seconds", func() bool {
		var leading bool
		f.query(`SELECT EXISTS (SELECT FROM codename_queue.river_leader WHERE elected_at < now() - interval '5 seconds')`, &leading)
		return leading
	})
	var scheduled int
	f.query("SELECT count(*) FROM codename_queue.river_job WHERE kind = ANY($1)", &scheduled, r4PeriodicKinds)
	if scheduled != 0 {
		f.t.Fatalf("a worker without GitHub supply or registry collection scheduled %d R4 periodic jobs", scheduled)
	}
}
