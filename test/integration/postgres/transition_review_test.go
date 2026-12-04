//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/signing"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func TestTransitionReviewFencesFormerConnector(t *testing.T) {
	lab := newConnectorLedger(t)
	_, err := lab.worker.EdgeRouteBinding(lab.ctx, lab.step(2), postgres.DockerRouteShift{
		Agent: mustID(t, connectorAgent), Target: mustID(t, connectorTarget), Enrollment: 2,
	})
	if err != nil {
		t.Fatalf("edge binding lookup: %v (%v)", err, errors.Unwrap(err))
	}
	oldPublic, oldKey, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	lab.exec("UPDATE codename.agents SET public_key_fingerprint=sha256($1::bytea) WHERE id=$2", []byte(oldPublic), connectorAgent)
	lab.certify(oldPublic, 2, true, false)
	seed := sha256.Sum256([]byte(retirementKeyID))
	key, err := signing.NewEd25519(seed[:])
	require(t, err)
	public := key.PublicKey()
	lab.exec(`INSERT INTO codename.trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
VALUES ($1,$2,'work-signing',1,$3,now()-interval '1 minute',now()+interval '1 hour')`, lab.installation, retirementKeyID, public[:])
	lab.recordConnectorStage(t, oldKey, key, 0, runtime.KubernetesPrepare, work.ID{}, "")
	lab.recordConnectorStage(t, oldKey, key, 2, runtime.KubernetesShift, work.ID{}, "")
	lab.exec(`UPDATE codename.operations SET phase='Held', reason='result-unknown' WHERE id=$1`, ledgerOperation)
	request := ports.TransitionAdoptionRequest{
		Scope: model.ScopeRef{InstallationID: lab.installation, OrganizationID: lab.org,
			ProjectID: mustID(t, "00000000-0000-4000-8000-0000000000a2"), EnvironmentID: mustID(t, "00000000-0000-4000-8000-0000000000a3")},
		Operation: mustID(t, ledgerOperation), Resource: mustID(t, connectorService), Target: mustID(t, connectorTarget),
	}
	verify := func(input postgres.TransitionReview) (ports.TransitionAdoptionEvidence, error) {
		if input.Node.Target != request.Target || input.Evidence.PreviousAgent != mustID(t, connectorAgent) ||
			input.Evidence.Agent != mustID(t, strangerAgent) || input.Floor != 2 || input.Evidence.Journal != 0 {
			t.Fatalf("unexpected transition evidence: %+v", input.Evidence)
		}
		evidence := input.Evidence
		evidence.Revision = mustID(t, ledgerRevision)
		return evidence, nil
	}
	if _, err := lab.signer.ReviewTransition(lab.ctx, request, verify); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("review with current writer: %v (%v)", err, errors.Unwrap(err))
	}

	lab.exec("UPDATE codename.agents SET revoked_at=now() WHERE id=$1", connectorAgent)
	lab.exec(stranger("NULL"))
	newPublic := lab.newKey()
	lab.exec("UPDATE codename.agents SET public_key_fingerprint=sha256($1::bytea) WHERE id=$2", []byte(newPublic), strangerAgent)
	lab.certifyAgent(strangerAgent, newPublic, 2, true, false)
	lab.exec(`INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key)
SELECT org_id,id,enrollment_generation,sha256(delivery_public_key),delivery_public_key FROM codename.agents WHERE id=$1`, strangerAgent)
	session := newFixtureID(t)
	lab.exec(`INSERT INTO codename.agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,
journal_instance,counter,journal_digest,active_session_id,observed_at,observation_heartbeat_sequence,observation_lease_until)
VALUES ($1,$2,2,1,$3,0,sha256(''::bytea),$4,now(),3,now()+interval '1 minute')`,
		lab.org, strangerAgent, newFixtureID(t), session)
	lab.exec(`INSERT INTO codename.agent_observation_watermarks(org_id,agent_id,session_id,heartbeat_sequence,resource_id,observation_sequence,validated_at)
VALUES ($1,$2,$3,3,$4,2,now())`, lab.org, strangerAgent, session, request.Resource)
	if _, err := lab.signer.ReviewTransition(lab.ctx, request, verify); !errors.Is(err, errcode.RUN002) {
		t.Fatalf("a live previous work permit authorized adoption: %v", err)
	}
	expired := time.Now().Add(-time.Minute)
	lab.exec(`UPDATE codename.step_signing_intents SET expires_at=$2,issued_at=$3 WHERE operation_id=$1`,
		ledgerOperation, expired, expired.Add(-20*time.Second))
	got, err := lab.signer.ReviewTransition(lab.ctx, request, verify)
	if err != nil {
		t.Fatalf("review with replacement: %v (%v)", err, errors.Unwrap(err))
	}
	if got.Session != session || got.Revision != mustID(t, ledgerRevision) {
		t.Fatalf("review lost the current session or placed revision: %+v", got)
	}

	plan := newFixtureID(t)
	raw, err := json.Marshal(map[string]any{"baseGeneration": 1, "resourceRef": request.Resource, "targetRef": request.Target, "reason": "restore test"})
	require(t, err)
	evidence, err := json.Marshal(got)
	require(t, err)
	digest, evidenceDigest := sha256.Sum256(raw), sha256.Sum256(evidence)
	lab.exec(`
INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,
 action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,
 base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT org_id,$2,project_id,environment_id,actor_id,'human','planAdoptOperationTransition','Operation',$3,
 $5,$6,$5,$4,'[]',1,base_policy_generation,trust_generation,'sensitive','instant',1,'Ready',now()+interval '1 minute'
FROM codename.change_plans WHERE id=$1`, ledgerPlan, plan, request.Operation, raw, digest[:], evidenceDigest[:])
	lab.exec("INSERT INTO codename.plan_index (id,org_id) VALUES ($1,$2)", plan, lab.org)
	confirm := ports.TransitionAdoptionConfirmation{PlanID: model.PlanID(plan), Digest: work.Digest{1}}
	if err := lab.signer.ConfirmTransition(lab.ctx, lab.installation, confirm, verify); !errors.Is(err, errcode.PLAN003) {
		t.Fatalf("incorrect plan digest was not denied: %v (%v)", err, errors.Unwrap(err))
	}
	confirm.Digest = digest
	err = lab.signer.ConfirmTransition(lab.ctx, lab.installation, confirm, verify)
	if err != nil {
		t.Fatalf("state snapshot was not confirmed: %v (%v)", err, errors.Unwrap(err))
	}
	var found bool
	require(t, lab.admin.QueryRow(lab.ctx, `SELECT EXISTS (SELECT FROM codename.transition_adoption_verifications
WHERE (org_id,plan_id,plan_digest,evidence_digest)=($1,$2,$3,$4))`, lab.org, plan, digest[:], evidenceDigest[:]).Scan(&found))
	if !found {
		t.Fatal("the signer did not bind the committed plan to the reviewed evidence")
	}
}

func TestPostgresTransitionAdoptionMFA(t *testing.T) {
	ctx, admin, dsns := migratedFixture(t)
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	runAdapter(t, ctx, dsns, admin.Config().ConnString(), "-test.run=^TestTransitionAdoptionConsumesMFAOnce$")
	t.Run("BackupACL", func(t *testing.T) {
		backup := connect(t, ctx, dsns["backup"])
		_, err := backup.Exec(ctx, "SET ROLE codename_backup")
		require(t, err)
		var uses int
		require(t, backup.QueryRow(ctx, `SELECT count(*) FROM codename.transition_adoption_uses`).Scan(&uses))
		if uses != 1 {
			t.Fatalf("backup cannot read the committed transition adoption use: count=%d", uses)
		}
		for _, statement := range []string{
			`INSERT INTO codename.transition_adoption_uses DEFAULT VALUES`,
			`UPDATE codename.transition_adoption_uses SET signed_at=now()`,
			`DELETE FROM codename.transition_adoption_uses`,
		} {
			_, err := backup.Exec(ctx, statement)
			expectSQLState(t, statement, err, "42501", "permission denied")
		}
		runSQLFixture(t, ctx, admin, dsns, "db-backup-acl.sql")
	})
}
