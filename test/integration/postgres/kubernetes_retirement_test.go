//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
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
journal_instance,counter,journal_digest,active_session_id,observed_at,observation_heartbeat_sequence,observation_lease_until)
VALUES ($1,$2,2,1,$3,1,sha256(''::bytea),$4,now(),3,now()+interval '1 minute')`, lab.org, strangerAgent, newFixtureID(t), session)
	lab.exec(`INSERT INTO codename.agent_observation_watermarks(org_id,agent_id,session_id,heartbeat_sequence,resource_id,observation_sequence,validated_at)
VALUES ($1,$2,$3,3,$4,2,now())`, lab.org, strangerAgent, session, service)
	now := time.Now().UTC()
	seen := agentwire.RuntimeObservation(runtime.ResourceRef{ID: service, Generation: 1},
		runtime.Observation{RevisionID: revision, Ready: true, ObservedAt: now,
			Conditions: []work.ResourceCondition{work.ResourceServing}}, runtime.AppliedResource{})
	challenge := work.SessionChallenge(session)
	seen.Sequence = 2
	fingerprint := sha256.Sum256(newPublic)
	seen.ReportProof = &agentwire.ReportProof{AgentId: strangerAgent, SessionId: session.String(), KeyId: hex.EncodeToString(fingerprint[:]),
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
	signedReport := sha256.Sum256(append(body, ed25519.Sign(node, body)...))
	lab.seedConnectorAdoption(t, revision, session, now, signedReport)
	lab.exec(`UPDATE codename.agent_progress_checkpoints SET observation_heartbeat_sequence=4 WHERE agent_id=$1`, strangerAgent)
	lab.exec(`UPDATE codename.agent_observation_watermarks SET heartbeat_sequence=4,observation_sequence=3 WHERE agent_id=$1`, strangerAgent)
	signed, err = bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, retirementKeyID, key,
		ports.ApprovedStepRef{Key: fence.Key, Fence: fence})
	if len(ports.WirePayload(signed).Bytes()) != 0 || !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("the adopter reused an observation below the authenticated floor: %v", err)
	}
	lab.exec(`UPDATE codename.agent_observation_watermarks SET observation_sequence=2 WHERE agent_id=$1`, strangerAgent)
	signed, err = bootstrap.SignWorkFixture(lab.ctx, lab.signer, lab.installation, retirementKeyID, key,
		ports.ApprovedStepRef{Key: fence.Key, Fence: fence})
	require(t, err)
	require(t, lab.admin.QueryRow(lab.ctx,
		"SELECT count(*) FROM codename.signed_envelopes WHERE operation_id=$1 AND step_no=4", ledgerOperation).Scan(&count))
	if count != 1 || len(ports.WirePayload(signed).Bytes()) == 0 {
		t.Fatalf("the approved connector adoption did not authorize the transition: signatures=%d", count)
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

func (lab *connectorLedger) seedConnectorAdoption(t *testing.T, revision, session work.ID, at time.Time, report work.Digest) {
	t.Helper()
	var stage int64
	var workDigest []byte
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT resource_fence::bigint,work_digest::bytea FROM codename.step_signing_intents
WHERE operation_id=$1 AND step_no=2`, ledgerOperation).Scan(&stage, &workDigest))
	expired := time.Now().Add(-time.Minute)
	lab.exec(`UPDATE codename.step_signing_intents SET expires_at=$2,issued_at=$3 WHERE operation_id=$1 AND step_no=2`,
		ledgerOperation, expired, expired.Add(-20*time.Second))
	evidence := ports.TransitionAdoptionEvidence{
		TransitionAdoptionRequest: ports.TransitionAdoptionRequest{
			Scope: model.ScopeRef{InstallationID: lab.installation, OrganizationID: lab.org,
				ProjectID: mustID(t, "00000000-0000-4000-8000-0000000000a2"), EnvironmentID: mustID(t, "00000000-0000-4000-8000-0000000000a3")},
			Operation: mustID(t, ledgerOperation), Resource: mustID(t, connectorService), Target: mustID(t, connectorTarget),
		},
		PreviousAgent: mustID(t, connectorAgent), Agent: mustID(t, strangerAgent), Session: session, Revision: revision,
		Application: mustID(t, connectorApp), Placement: mustID(t, connectorPlacement),
		Generation: 1, Fence: uint64(stage), Enrollment: 2, Trust: 1, Sequence: 2, Journal: 1, ObservedAt: at,
		PreviousWork: work.Digest(workDigest), Report: report,
	}
	raw, err := json.Marshal(evidence)
	require(t, err)
	digest := sha256.Sum256(raw)
	plan, operation, challenge := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	planDigest := sha256.Sum256([]byte("verified adoption plan"))
	applyDigest, err := requestproof.ApplyDigest("sha256:"+work.Digest(planDigest).String(), "")
	require(t, err)
	var user, approver string
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT principal_user_id::text,principal_session_id::text
FROM codename.operation_authorizations WHERE operation_id=$1`, ledgerOperation).Scan(&user, &approver))
	lab.exec(`INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,
 action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,
 base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT org_id,$2,project_id,environment_id,actor_id,'human','planAdoptOperationTransition','Operation',$3,
 $4,$5,$4,'{}','[]',1,base_policy_generation,trust_generation,'sensitive','instant',1,'Applied',now()+interval '1 minute'
FROM codename.change_plans WHERE id=$1`, ledgerPlan, plan, evidence.Operation, planDigest[:], digest[:])
	lab.exec(`INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
 subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,finished_at)
SELECT org_id,$2,project_id,environment_id,id,plan_digest,actor_id,'Operation',subject_id,action,'environment','managed',$3,
 trust_generation,base_policy_generation,'Succeeded',now() FROM codename.change_plans WHERE id=$1`, plan, operation, approver)
	lab.exec(`INSERT INTO codename.operation_authorizations (org_id,operation_id,plan_digest,subject_id,policy_generation,authority,
 principal_user_id,principal_session_id,authorized_by)
SELECT org_id,id,plan_digest,subject_id,policy_generation,authority,$2,$3,$2 FROM codename.operations WHERE id=$1`,
		operation, user, approver)
	lab.exec(`INSERT INTO codename.step_up_challenges(id,session_id,operation_id,request_digest,challenge_expires_at)
VALUES ($1,$2,'applyChangePlan',$3,now()+interval '1 minute')`, challenge, approver, applyDigest[:])
	lab.exec(`INSERT INTO codename.mfa_consumptions(challenge_id,session_id,action,action_intent_digest)
VALUES ($1,$2,'applyChangePlan',$3)`, challenge, approver, applyDigest[:])
	lab.exec(`INSERT INTO codename.transition_adoption_verifications (org_id,plan_id,plan_digest,evidence_digest,expires_at)
VALUES ($1,$2,$3,$4,now()+interval '1 minute')`, lab.org, plan, planDigest[:], digest[:])
	lab.exec(`INSERT INTO codename.transition_adoptions (org_id,previous_operation_id,target_id,resource_id,adoption_operation_id,
 plan_id,plan_digest,previous_fence,evidence,evidence_digest,reason,mfa_challenge_id,approver_session_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'test reviewed transition',$11,$12)`, lab.org, evidence.Operation, evidence.Target,
		evidence.Resource, operation, plan, planDigest[:], stage, raw, digest[:], challenge, approver)
}
