//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

// seedAdoptedTransition supplies the worker and signer rows to an API-only
// fixture. The product tests exercise the real capture and confirmation path.
func seedAdoptedTransition(t *testing.T, ctx context.Context, admin *pgx.Conn, org, parent, resource work.ID, step int, adopt bool) {
	t.Helper()
	var app, agent, target, session work.ID
	require(t, admin.QueryRow(ctx, `SELECT o.subject_id::text,a.id::text,a.target_id::text,h.id::text
FROM codename.operations o
JOIN codename.placements p ON (p.org_id,p.application_id)=(o.org_id,o.subject_id)
JOIN codename.placement_group_targets g ON (g.org_id,g.group_id)=(p.org_id,p.group_id)
JOIN codename.agents a ON (a.org_id,a.target_id)=(g.org_id,g.target_id)
JOIN codename.human_sessions h ON h.user_id=o.actor_id
WHERE (o.org_id,o.id)=($1,$2) ORDER BY p.name,a.id,h.authenticated_at DESC LIMIT 1`, org, parent).
		Scan((*stringID)(&app), (*stringID)(&agent), (*stringID)(&target), (*stringID)(&session)))
	write := func(query string, args ...any) {
		t.Helper()
		_, err := admin.Exec(ctx, query, args...)
		require(t, err)
	}
	write(`UPDATE codename.operations SET phase='Held',reason='result-unknown',finished_at=NULL WHERE (org_id,id)=($1,$2)`, org, parent)
	write(`INSERT INTO codename.operation_steps(org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id)
VALUES ($1,$2,$3,1,sha256('fixture'),$4,$5) ON CONFLICT DO NOTHING`, org, parent, step, target, agent)
	write(`INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
 resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
 policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES ($1,$2,$3,1,1,$4,$5,'edge',$6,1,1,sha256('fixture'),sha256(uuid_send($2)||int4send($3)),
 'ApplyRoute','fixture',now()-interval '100 seconds',now()-interval '90 seconds',1,1,1,1) ON CONFLICT DO NOTHING`, org, parent, step, target, agent, resource)
	write(`INSERT INTO codename.signed_envelopes(org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES ($1,$2,$3,1,'transition-test',decode(repeat('ab',64),'hex')) ON CONFLICT DO NOTHING`, org, parent, step)
	if !adopt {
		return
	}
	plan, operation, challenge := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	write(`INSERT INTO codename.change_plans(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
 input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
 risk_level,impact,change_count,phase,expires_at)
SELECT org_id,$3,project_id,environment_id,actor_id,'human','planAdoptOperationTransition','Operation',id,
 sha256('input'),sha256('evidence'),sha256('plan'),'{}','[]',1,policy_generation,trust_generation,
 'sensitive','instant',1,'Applied',now()+interval '1 minute' FROM codename.operations WHERE (org_id,id)=($1,$2)`, org, parent, plan)
	write(`INSERT INTO codename.operations(org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
 subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,finished_at)
SELECT org_id,$3,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',
 $4,trust_generation,base_policy_generation,'Succeeded',clock_timestamp() FROM codename.change_plans WHERE (org_id,id)=($1,$2)`, org, plan, operation, session)
	write(`INSERT INTO codename.step_up_challenges(id,session_id,operation_id,request_digest,challenge_expires_at)
VALUES ($1,$2,'applyChangePlan',sha256('plan'),now()+interval '1 minute')`, challenge, session)
	write(`INSERT INTO codename.mfa_consumptions(challenge_id,session_id,action,action_intent_digest)
VALUES ($1,$2,'applyChangePlan',sha256('plan'))`, challenge, session)
	write(`INSERT INTO codename.transition_adoption_verifications(org_id,plan_id,plan_digest,evidence_digest,expires_at)
VALUES ($1,$2,sha256('plan'),sha256('evidence'),now()+interval '1 minute')`, org, plan)
	write(`INSERT INTO codename.transition_adoptions(org_id,previous_operation_id,target_id,resource_id,adoption_operation_id,
 plan_id,plan_digest,previous_fence,evidence,evidence_digest,reason,mfa_challenge_id,approver_session_id)
VALUES ($1,$2,$3,$4,$5,$6,sha256('plan'),1,jsonb_build_object('Application',$7::uuid),sha256('evidence'),'fixture',$8,$9)`,
		org, parent, target, resource, operation, plan, app, challenge, session)
}

func requireAdoptionHold(t *testing.T, ctx context.Context, admin *pgx.Conn, org, operation work.ID) {
	t.Helper()
	var held bool
	require(t, admin.QueryRow(ctx, `SELECT phase='Held' AND reason='result-unknown' AND finished_at IS NULL FROM codename.operations
WHERE (org_id,id)=($1,$2)`, org, operation).Scan(&held))
	if !held {
		t.Fatalf("accepted successor changed the incident %s before takeover", operation)
	}
}

func (b *imageBinding) requireAdoptionConflict(t *testing.T, plan server.ChangePlan, blocker work.ID, adopted bool) {
	t.Helper()
	problem := b.conflicted(t, plan, "E-RES-002")
	if problem.OperationRef == nil || work.ID(*problem.OperationRef) != blocker ||
		(adopted && !strings.Contains(problem.Detail, "codename operation adopt-transition")) {
		t.Fatalf("admission did not report the blocking operation %s: %+v", blocker, problem)
	}
}

func (b *imageBinding) checkAdoptedAppAdmission(t *testing.T, path string, generation int64, placement, parent, secret work.ID, rollback server.ChangePlan) {
	t.Helper()
	deployment := func(t *testing.T) server.ChangePlan {
		_, base := b.application(t, "web")
		return b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": base,
			"oci": map[string]any{"digest": "sha256:" + work.Digest{3}.String()}})
	}
	firstRoute, secondRoute := newFixtureID(t), newFixtureID(t)
	seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, firstRoute, 2, false)
	b.requireAdoptionConflict(t, deployment(t), parent, false)
	seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, secondRoute, 3, false)
	seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, firstRoute, 2, true)
	b.requireAdoptionConflict(t, deployment(t), parent, true)
	seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, secondRoute, 3, true)
	b.checkAdoptionCoverage(t, deployment, parent, firstRoute)

	// The fully adopted operation also admits a rollout when evidence uses a
	// different valid UUID spelling.
	b.exec(t, `UPDATE codename.transition_adoptions
SET evidence=jsonb_build_object('Application','{' || (evidence->>'Application') || '}')
WHERE (org_id,previous_operation_id)=($1,$2)`, b.org, parent)

	t.Run("AdoptedHoldBlocksNonRollout", func(t *testing.T) {
		b.checkAdoptedUndeployedApp(t, parent)
		b.requireAdoptionConflict(t, b.planned(t, b.env+"/spec/plan", b.specRequest(t,
			imageApplication("web", "registry.example.test/binding/next:v2", b.group))), parent, true)
		b.requireAdoptionConflict(t, b.planned(t, b.orgPath+"/secret-refs/"+secret.String()+"/bind/plan", server.SecretBindingPlan{
			ApplicationRef: server.UID(b.web), Service: "web", Key: "APP_SERIALIZED_SECRET", Delivery: "file", Version: 1,
			BaseGeneration: server.Generation(generation),
		}), parent, true)
		const resolutions = `SELECT count(*) FROM codename.operations WHERE (org_id,subject_id)=($1,$2) AND action='planResolveHeldOperation'`
		var before, after int
		require(t, b.admin.QueryRow(b.ctx, resolutions, b.org, parent).Scan(&before))
		b.refused(t, "/api/v1/operations/"+parent.String()+"/resolve-held/plan", map[string]any{
			"baseGeneration": 1, "resolution": "skip", "reason": "already adopted",
		}, 409, "E-RES-002")
		require(t, b.admin.QueryRow(b.ctx, resolutions, b.org, parent).Scan(&after))
		if before != after {
			t.Fatal("resolving an adopted incident wrote a new operation")
		}
	})

	queued := b.concurrentAdoptedDeployments(t, [2]server.ChangePlan{deployment(t), deployment(t)})
	b.requireAdoptionConflict(t, deployment(t), work.ID(queued.Metadata.Uid), false)
	cancelPath := "/api/v1/operations/" + work.ID(queued.Metadata.Uid).String() + "/cancel/plan"
	b.accepted(t, b.planned(t, cancelPath, server.BaseGeneration{BaseGeneration: 1}))
	requireAdoptionHold(t, b.ctx, b.admin, b.org, parent)
	retry := b.accepted(t, deployment(t))
	requireAdoptionHold(t, b.ctx, b.admin, b.org, parent)
	finishFixtureRelease(t, b.ctx, b.admin, b.org, work.ID(retry.Metadata.Uid), "Cancelled")
	// The cancelled operation did not take over the adoption. A new rollback can still do so.
	_, base := b.application(t, "web")
	if base != generation {
		rollback = b.planned(t, path+"/releases/rollback/plan", map[string]any{"baseGeneration": base, "placementRef": placement.String()})
	}
	next := b.accepted(t, rollback)
	requireAdoptionHold(t, b.ctx, b.admin, b.org, parent)
	finishFixtureRelease(t, b.ctx, b.admin, b.org, work.ID(next.Metadata.Uid), "Cancelled")
}

func (b *imageBinding) checkAdoptionCoverage(t *testing.T, deployment func(*testing.T) server.ChangePlan, parent, resource work.ID) {
	t.Helper()
	var adoption work.ID
	require(t, b.admin.QueryRow(b.ctx, `SELECT adoption_operation_id::text FROM codename.transition_adoptions
WHERE (org_id,previous_operation_id,resource_id)=($1,$2,$3)`, b.org, parent, resource).Scan((*stringID)(&adoption)))

	t.Run("AdoptionEvidenceApp", func(t *testing.T) {
		const updateEvidence = `UPDATE codename.transition_adoptions SET evidence=jsonb_build_object('Application',$3::text)
WHERE (org_id,adoption_operation_id)=($1,$2)`
		t.Run("Missing", func(t *testing.T) {
			t.Cleanup(func() { b.exec(t, updateEvidence, b.org, adoption, b.web.String()) })
			b.exec(t, `UPDATE codename.transition_adoptions SET evidence=evidence - 'Application'
WHERE (org_id,adoption_operation_id)=($1,$2)`, b.org, adoption)
			b.requireAdoptionConflict(t, deployment(t), parent, true)
		})
		for _, test := range []struct{ name, application string }{
			{"DifferentUUID", newFixtureID(t).String()},
			{"NonUUID", "not-a-uuid"},
			{"Empty", ""},
			{"InvalidHex", "00000000-0000-0000-0000-00000000000g"},
		} {
			t.Run(test.name, func(t *testing.T) {
				t.Cleanup(func() { b.exec(t, updateEvidence, b.org, adoption, b.web.String()) })
				b.exec(t, updateEvidence, b.org, adoption, test.application)
				b.requireAdoptionConflict(t, deployment(t), parent, true)
			})
		}
	})
	t.Run("SignedNonTransitionIntent", func(t *testing.T) {
		// Leave a second signed intent for the same target and resource as the adoption.
		seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, resource, 4, false)
		t.Cleanup(func() {
			b.exec(t, `UPDATE codename.operation_steps SET completed_at=clock_timestamp()
WHERE (org_id,operation_id,step_no)=($1,$2,4)`, b.org, parent)
		})
		b.exec(t, `UPDATE codename.step_signing_intents SET role='cluster-connector',authorized_action='SetReplicas'
WHERE (org_id,operation_id,step_no)=($1,$2,4)`, b.org, parent)
		b.requireAdoptionConflict(t, deployment(t), parent, true)
		// A transition action from a role outside the allowed pair also blocks.
		b.exec(t, `UPDATE codename.step_signing_intents SET authorized_action='ApplyRoute'
WHERE (org_id,operation_id,step_no)=($1,$2,4)`, b.org, parent)
		b.requireAdoptionConflict(t, deployment(t), parent, true)
	})
	t.Run("FailedAdoptionOperation", func(t *testing.T) {
		const updatePhase = `UPDATE codename.operations SET phase=$3 WHERE (org_id,id)=($1,$2)`
		t.Cleanup(func() { b.exec(t, updatePhase, b.org, adoption, "Succeeded") })
		b.exec(t, updatePhase, b.org, adoption, "Failed")
		b.requireAdoptionConflict(t, deployment(t), parent, true)
	})
	t.Run("WrongAdoptionOperationAction", func(t *testing.T) {
		const updateAction = `UPDATE codename.operations SET action=$3 WHERE (org_id,id)=($1,$2)`
		t.Cleanup(func() { b.exec(t, updateAction, b.org, adoption, "planAdoptOperationTransition") })
		b.exec(t, updateAction, b.org, adoption, "planResolveHeldOperation")
		b.requireAdoptionConflict(t, deployment(t), parent, true)
	})
	t.Run("WrongAdoptionOperationSubject", func(t *testing.T) {
		const updateSubject = `UPDATE codename.operations SET subject_id=$3 WHERE (org_id,id)=($1,$2)`
		t.Cleanup(func() { b.exec(t, updateSubject, b.org, adoption, parent) })
		b.exec(t, updateSubject, b.org, adoption, newFixtureID(t))
		b.requireAdoptionConflict(t, deployment(t), parent, true)
	})
	otherProject, otherEnvironment := newFixtureID(t), newFixtureID(t)
	b.exec(t, `INSERT INTO codename.projects(org_id,id,name) VALUES ($1,$2,'adoption-scope')`, b.org, otherProject)
	b.exec(t, `INSERT INTO codename.environments(org_id,project_id,id,name) VALUES ($1,$2,$3,'adoption-scope')`,
		b.org, b.project, otherEnvironment)
	const updateScope = `UPDATE codename.operations SET project_id=$3,environment_id=$4 WHERE (org_id,id)=($1,$2)`
	for _, test := range []struct {
		name                 string
		project, environment work.ID
	}{
		{"WrongAdoptionOperationProject", otherProject, b.environment},
		{"WrongAdoptionOperationEnvironment", b.project, otherEnvironment},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The schema ties environment to project and operation scope to the plan.
			// Inject just the inconsistent operation scope in this fixture transaction.
			require(t, pgx.BeginFunc(b.ctx, b.admin, func(tx pgx.Tx) error {
				if _, err := tx.Exec(b.ctx, "SET LOCAL session_replication_role = replica"); err != nil {
					return err
				}
				_, err := tx.Exec(b.ctx, updateScope, b.org, adoption, test.project, test.environment)
				return err
			}))
			t.Cleanup(func() { b.exec(t, updateScope, b.org, adoption, b.project, b.environment) })
			b.requireAdoptionConflict(t, deployment(t), parent, true)
		})
	}
}

func (b *imageBinding) concurrentAdoptedDeployments(t *testing.T, plans [2]server.ChangePlan) server.Operation {
	t.Helper()
	responses := make(chan apiResult, len(plans))
	start := make(chan struct{})
	for _, plan := range plans {
		path := "/api/v1/change-plans/" + work.ID(plan.Metadata.Uid).String() + "/apply"
		headers := map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}
		if stepUpRequired(plan) {
			headers["Codename-Step-Up"] = b.applyStepUp(t, plan)
		}
		go func() {
			<-start
			responses <- b.send(b.ctx, false, http.MethodPost, path, b.bearer, map[string]any{}, headers)
		}()
	}
	close(start)
	var accepted server.Operation
	var conflict server.Problem
	for range plans {
		response := <-responses
		require(t, response.err)
		switch response.status {
		case http.StatusAccepted:
			require(t, json.Unmarshal(response.body, &accepted))
		case http.StatusConflict:
			require(t, json.Unmarshal(response.body, &conflict))
		default:
			t.Fatalf("concurrent deployment returned HTTP %d: %s", response.status, response.body)
		}
	}
	if conflict.Code != "E-RES-002" || conflict.OperationRef == nil || *conflict.OperationRef != accepted.Metadata.Uid {
		t.Fatalf("the two apply requests did not identify a single winner: operation=%s conflict=%+v", accepted.Metadata.Uid, conflict)
	}
	return accepted
}

func (b *imageBinding) checkAdoptedUndeployedApp(t *testing.T, original work.ID) {
	t.Helper()
	const name = "adopted-undeployed"
	b.applySpec(t, imageApplication(name, bindingImage+":v1", b.group))
	app, generation := b.application(t, name)
	var placement work.ID
	require(t, b.admin.QueryRow(b.ctx, `SELECT id::text FROM codename.placements WHERE (org_id,application_id)=($1,$2)`, b.org, app).
		Scan((*stringID)(&placement)))
	plan, parent := newFixtureID(t), newFixtureID(t)
	b.exec(t, `INSERT INTO codename.change_plans(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
 input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
 risk_level,impact,change_count,phase,expires_at)
SELECT org_id,$3,project_id,environment_id,actor_id,'human','planAppDeploy','Application',$4,
 sha256('input'),sha256('diff'),sha256('plan'),'{}','[]',1,policy_generation,trust_generation,
 'change','rolling',1,'Applied',now()+interval '1 minute' FROM codename.operations WHERE (org_id,id)=($1,$2)`, b.org, original, plan, app)
	b.exec(t, `INSERT INTO codename.operations(org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
 subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,reason)
SELECT org_id,$3,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',
 actor_id,trust_generation,base_policy_generation,'Held','result-unknown' FROM codename.change_plans WHERE (org_id,id)=($1,$2)`, b.org, plan, parent)
	seedAdoptedTransition(t, b.ctx, b.admin, b.org, parent, newFixtureID(t), 2, true)
	path := b.env + "/applications/" + app.String()
	b.requireAdoptionConflict(t, b.planned(t, path+"/delete/plan", server.BaseGeneration{BaseGeneration: int(generation)}), parent, true)
	b.requireAdoptionConflict(t, b.planned(t, path+"/scale/plan", server.ScalePlan{BaseGeneration: generation,
		PlacementRef: server.UID(placement), Replicas: 2}), parent, true)
}
