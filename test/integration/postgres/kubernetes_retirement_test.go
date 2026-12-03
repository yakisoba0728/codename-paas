//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const retirementKeyID = "retirement-product-test"

func TestConnectorRetirementRequiresVerifiedServing(t *testing.T) {
	for _, outcome := range []struct {
		name  string
		check bool
		code  string
		allow bool
	}{
		{name: "no check"},
		{name: "serving check failed", check: true, code: string(errcode.RUN002)},
		{name: "serving check completed", check: true, allow: true},
	} {
		t.Run(outcome.name, func(t *testing.T) {
			lab := newConnectorLedger(t)
			public, node, err := ed25519.GenerateKey(rand.Reader)
			require(t, err)
			fingerprint := sha256.Sum256(public)
			lab.exec("UPDATE codename.agents SET public_key_fingerprint=$1 WHERE id=$2", fingerprint[:], connectorAgent)
			lab.certify(public, 2, true, false)
			seed := sha256.Sum256([]byte(retirementKeyID))
			key, err := signing.NewEd25519(seed[:])
			require(t, err)
			signingPublic := key.PublicKey()
			lab.exec(`INSERT INTO codename.trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,$2,'work-signing',1,$3,now()-interval '1 minute',now()+interval '1 hour')`, lab.installation, retirementKeyID, signingPublic[:])

			previous := newFixtureID(t)
			lab.recordConnectorStage(t, node, key, 0, runtime.KubernetesPrepare, work.ID{}, "")
			lab.recordConnectorStage(t, node, key, 2, runtime.KubernetesShift, previous, "")
			if outcome.check {
				lab.recordConnectorStage(t, node, key, 3, runtime.KubernetesShift, mustID(t, ledgerRevision), outcome.code)
			}

			input, raw, err := agentwire.PrepareKubernetesRetirement(mustID(t, connectorService), previous, "ledger-workload", 4*time.Second)
			require(t, err)
			fence := lab.proposeConnectorInput(t, 5, input, raw)
			ref := ports.ApprovedStepRef{Key: fence.Key, Fence: fence}
			signed, err := bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, retirementKeyID, key, ref)
			var count int
			require(t, lab.admin.QueryRow(lab.ctx,
				"SELECT count(*) FROM codename.signed_envelopes WHERE operation_id=$1 AND step_no=5", ledgerOperation).Scan(&count))
			if outcome.allow {
				require(t, err)
				if count != 1 || len(ports.WirePayload(signed).Bytes()) == 0 {
					t.Fatal("the positive serving receipt did not permit retirement")
				}
			} else if count != 0 || len(ports.WirePayload(signed).Bytes()) != 0 || !errors.Is(err, cpipc.ErrDenied) {
				t.Fatalf("retirement with missing or failed serving evidence: signatures=%d, error=%v", count, err)
			}
		})
	}
}

func TestReplacementConnectorObservationDoesNotAuthorizeShift(t *testing.T) {
	lab := newConnectorLedger(t)
	lab.exec(`UPDATE codename.applications SET spec=jsonb_set(spec, '{placements,0,rollout}',
'{"minReadySeconds":0,"drainTimeout":4}'::jsonb) WHERE id=$1`, connectorApp)
	oldPublic, oldNode, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	lab.exec("UPDATE codename.agents SET public_key_fingerprint=sha256($1::bytea) WHERE id=$2", []byte(oldPublic), connectorAgent)
	lab.certify(oldPublic, 2, true, false)
	seed := sha256.Sum256([]byte(retirementKeyID))
	key, err := signing.NewEd25519(seed[:])
	require(t, err)
	public := key.PublicKey()
	lab.exec(`INSERT INTO codename.trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,$2,'work-signing',1,$3,now()-interval '1 minute',now()+interval '1 hour')`, lab.installation, retirementKeyID, public[:])
	lab.recordConnectorStage(t, oldNode, key, 0, runtime.KubernetesPrepare, work.ID{}, "")
	lab.recordConnectorStage(t, oldNode, key, 2, runtime.KubernetesShift, work.ID{}, "")
	lab.exec("UPDATE codename.agents SET revoked_at=now() WHERE id=$1", connectorAgent)
	lab.exec(stranger("NULL"))
	newPublic, node, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	lab.exec("UPDATE codename.agents SET public_key_fingerprint=sha256($1::bytea) WHERE id=$2", []byte(newPublic), strangerAgent)
	lab.certifyAgent(strangerAgent, newPublic, 2, true, false)
	lab.exec(`INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key)
SELECT org_id,id,enrollment_generation,sha256(delivery_public_key),delivery_public_key FROM codename.agents WHERE id=$1`, strangerAgent)
	lab.recordConnectorStage(t, node, key, 3, runtime.KubernetesPrepare, work.ID{}, "")

	service, revision := mustID(t, connectorService), mustID(t, ledgerRevision)
	session := newFixtureID(t)
	lab.exec(`INSERT INTO codename.agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,
journal_instance,counter,journal_digest,active_session_id,observed_at)
VALUES ($1,$2,2,1,$3,1,sha256(''::bytea),$4,now())`, lab.org, strangerAgent, newFixtureID(t), session)
	now := time.Now().UTC()
	seen := agentwire.RuntimeObservation(runtime.ResourceRef{ID: service, Generation: 1},
		runtime.Observation{RevisionID: revision, ObservedAt: now}, runtime.AppliedResource{})
	challenge := work.SessionChallenge(session)
	seen.Sequence = 2
	seen.ReportProof = &agentwire.ReportProof{AgentId: strangerAgent, SessionId: session.String(), KeyId: "node-key",
		JournalCounter: 1, ReportSequence: 2, SessionChallenge: challenge[:]}
	body, err := agentwire.SigningInput(seen)
	require(t, err)
	lab.exec(`INSERT INTO codename.resource_observations (org_id,target_id,agent_id,observation_seq,observed_at,trust_generation,
observation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
VALUES ($1,$2,$3,2,$4,1,jsonb_build_object('resource_id',$5::text),1,sha256($6::bytea),sha256($6::bytea),$6,'node-key',$7)`,
		lab.org, connectorTarget, strangerAgent, now, connectorService, body, ed25519.Sign(node, body))

	input, raw, err := agentwire.PrepareKubernetesRevision(runtime.KubernetesRevisionSpec{
		Stage: runtime.KubernetesShift, ExpectedActiveRevisionID: revision, Ref: work.ResourceRef{ID: service},
		RevisionID: revision, Repository: "docker.io/traefik/whoami", Digest: lab.image, Port: 80, Replicas: 1,
	}, "ledger-workload")
	require(t, err)
	fence := lab.proposeConnectorInput(t, 4, input, raw)
	signed, err := bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, retirementKeyID, key,
		ports.ApprovedStepRef{Key: fence.Key, Fence: fence})
	var count int
	require(t, lab.admin.QueryRow(lab.ctx,
		"SELECT count(*) FROM codename.signed_envelopes WHERE operation_id=$1 AND step_no=4", ledgerOperation).Scan(&count))
	if count != 0 || len(ports.WirePayload(signed).Bytes()) != 0 || !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("the replacement connector observation authorized a shift: signatures=%d, error=%v", count, err)
	}
}

func (lab *connectorLedger) proposeConnectorInput(t *testing.T, step work.StepNumber, input agentwire.SignerInput, raw []byte) ports.LeaseFence {
	t.Helper()
	key := lab.step(step)
	fence, err := lab.worker.PrepareKubernetesStep(lab.ctx, key, mustID(t, connectorPlacement), work.ID{}, input.Action,
		func(source postgres.KubernetesStep) ([]byte, work.Digest, error) {
			envelope, err := agentwire.PrepareSignerEnvelope(agentwire.SignerEnvelope{
				WorkAuthorization: agentwire.WorkAuthorization{WorkAttempt: agentwire.WorkAttempt{
					OperationID: work.ID(key.OperationID), AgentID: source.Agent, TargetID: source.Target,
					Step: key.Step, ResourceGeneration: work.Generation(source.Generation),
				}, InputDigest: input.Digest},
				InstallationID: lab.installation, OrganizationID: lab.org, ProjectID: source.Project, EnvironmentID: source.Environment,
				ResourceID: source.Service, ClusterTarget: true, Role: work.RoleClusterConnector, Scope: work.ScopeEnvironment, Input: input,
			})
			return raw, envelope.WorkDigest, err
		})
	require(t, err)
	return fence
}

func (lab *connectorLedger) recordConnectorStage(t *testing.T, node ed25519.PrivateKey, issuer *signing.Ed25519, step work.StepNumber,
	stage runtime.KubernetesRevisionStage, expect work.ID, code string) {
	t.Helper()
	service := mustID(t, connectorService)
	input, raw, err := agentwire.PrepareKubernetesRevision(runtime.KubernetesRevisionSpec{
		Stage: stage, ExpectedActiveRevisionID: expect, Ref: work.ResourceRef{ID: service},
		RevisionID: mustID(t, ledgerRevision), Repository: "docker.io/traefik/whoami", Digest: lab.image, Port: 80, Replicas: 1,
	}, "ledger-workload")
	require(t, err)
	fence := lab.proposeConnectorInput(t, step, input, raw)
	// These historical intents stand for work already issued and answered.
	var resourceFence uint64
	var agent string
	lab.sign(step, func(tx *postgres.SigningStepTx) error {
		row, err := tx.KubernetesEvidence(lab.ctx)
		if err != nil {
			return err
		}
		resourceFence, agent = row.Fence, row.Agent.String()
		signature, err := issuer.Sign(row.Input)
		if err != nil {
			return err
		}
		return tx.StoreSignature(lab.ctx, 1, retirementKeyID, signature)
	})
	receipt := &agentwire.Receipt{
		OperationId: ledgerOperation, Step: uint32(step), Attempt: fence.Attempt,
		Sequence: 1, LeaseFence: uint64(fence.Token), ResourceFence: resourceFence,
		ResourceGeneration: 1, ObservedGeneration: 1, ResourceIds: []string{service.String()},
		AgentId: agent, TargetId: connectorTarget, TrustGeneration: 1, EnrollmentGeneration: 2,
		WorkDigest: fence.WorkDigest[:], ReceiptPhase: agentwire.Completed, Code: code,
		ReportProof: &agentwire.ReportProof{AgentId: agent, SessionId: newFixtureID(t).String(),
			KeyId: "connector-key", JournalCounter: resourceFence, ReportSequence: resourceFence},
	}
	message, err := agentwire.SigningInput(receipt)
	require(t, err)
	lab.exec(`INSERT INTO codename.work_receipts (org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,
phase,observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature,result_code)
VALUES ($1,$2,$3,$4,1,1,$5,$6,'Completed',1,$7,sha256($8::bytea),sha256($8::bytea),$8,'connector-key',$9,nullif($10,''))`,
		lab.org, ledgerOperation, uint32(step), fence.WorkDigest[:], agent, connectorTarget,
		resourceFence, message, ed25519.Sign(node, message), code)
}
