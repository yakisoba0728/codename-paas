//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestPostgresNodeRevocationREST(t *testing.T) {
	ctx, db, dsns := migratedPostgres(t)
	fixture := startSupplyFixture(t, ctx, db, dsns, nil)
	f := &imageBinding{supplyFixture: fixture, project: fixture.project, environment: fixture.environment}
	signer, err := postgres.Open(ctx, dsns["signer"], postgres.Signer, 2)
	require(t, err)
	defer signer.Close()
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], f.installation, 2, postgres.DefaultLeaseTTL)
	require(t, err)
	defer worker.Close()
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	automation := f.issueSupplyCredential(t, identity.TokenSpec{Scope: scope}, map[string]any{
		"kind": "pat", "scopes": []string{"servers:write"},
	})
	for _, kind := range []string{"server", "cluster"} {
		t.Run(kind, func(t *testing.T) {
			cluster := kind == "cluster"
			host, target, agent := seedRevocableNode(t, f, cluster)
			var cleanup ports.StepKey
			var projectedPlacement string
			if !cluster {
				cleanup = stageRevokedRouteDeletion(t, f, host, target, agent)
				ready, err := worker.ReadyRouteDeletion(ctx, cleanup)
				require(t, err)
				if ready != nil {
					t.Fatal("route with a live target was eligible for CP-only deletion")
				}
			}
			if cluster {
				projectedPlacement = seedClusterPlacement(t, f, target)
			} else {
				assertUnrelatedRevocationDoesNotDeleteRoute(t, f, worker, cleanup, host)
			}
			path := f.orgPath + "/agents/" + agent.String() + "/revoke/plan"
			body := server.AgentRevokePlan{BaseGeneration: 1, Compromised: cluster, Reason: "retire fixture node"}
			var denied server.Problem
			f.callHeaders(t, false, "POST", path, automation, body, newPlanKey(), 403, &denied)
			if denied.Code != "E-AUTH-002" {
				t.Fatal("automation did not receive the human-only authorization error")
			}
			f.callHeaders(t, false, "POST", f.orgPath+"/agents/"+newFixtureID(t).String()+"/revoke/plan", f.bearer, body, newPlanKey(), 404, nil)
			f.callHeaders(t, false, "POST", path, f.bearer, map[string]any{"baseGeneration": 1, "reason": body.Reason}, newPlanKey(), 422, nil)
			wrong := body
			wrong.BaseGeneration = 0
			f.callHeaders(t, false, "POST", path, f.bearer, wrong, newPlanKey(), 409, &denied)
			if denied.Code != "E-PLAN-003" {
				t.Fatal("stale enrollment generation did not return E-PLAN-003")
			}
			agentScope := postgres.AgentScope{Installation: f.installation, Org: f.org, Agent: agent}
			live := func(tx *postgres.AgentTx) error {
				_, err := tx.ReportingIdentity(ctx)
				return err
			}
			require(t, signer.InAgentTx(ctx, agentScope, false, live))

			remove := f.orgPath + "/" + kind + "s/" + host.String() + "/remove/plan"
			blocked := f.planned(t, remove, server.BaseGeneration{BaseGeneration: 1})
			if !planContainsDifference(t, blocked, "live-agent") {
				t.Fatal("decommission review omitted live agent")
			}
			attemptInlinePlan(t, f, blocked, 409, "E-RES-002")
			plan := f.planned(t, path, body)
			if !stepUpRequired(plan) || !planContainsDifference(t, plan, "sealing-key") ||
				planContainsDifference(t, plan, "certificate") != cluster {
				t.Fatal("revocation plan omitted its MFA or mode-specific review")
			}
			attemptInlinePlan(t, f, plan, 403, "E-AUTH-003")
			proof := f.applyStepUp(t, plan)
			op := f.applied(t, plan, proof)
			if op.Status == nil || op.Status.Phase != "Succeeded" {
				t.Fatal("revocation operation did not succeed in its apply transaction")
			}
			if err := signer.InAgentTx(ctx, agentScope, false, live); err == nil {
				t.Fatal("signer still accepts the revoked identity")
			}
			assertRevocationRows(t, f, agent, work.ID(plan.Metadata.Uid), cluster)
			f.callHeaders(t, false, "POST", path, f.bearer, body, newPlanKey(), 409, &denied)
			if denied.Code != "E-RES-002" {
				t.Fatal("revoked identity did not return E-RES-002")
			}
			var certifiedKeys int
			require(t, signer.InSigningStep(ctx, f.installation, ports.StepKey{OrganizationID: f.org, OperationID: ports.OperationID(op.Metadata.Uid), Step: 1},
				func(tx *postgres.SigningStepTx) error {
					keys, err := tx.CertifiedKeys(ctx, agent, 1, 1)
					certifiedKeys = len(keys)
					return err
				}))
			if (certifiedKeys == 0) != cluster {
				t.Fatal("historical certificates were not retained or rejected according to revocation mode")
			}

			if !cluster {
				stillBlocked := f.planned(t, remove, server.BaseGeneration{BaseGeneration: 1})
				attemptInlinePlan(t, f, stillBlocked, 409, "E-RES-002")
				assertRevokedRouteDeletion(t, f, worker, cleanup)
			}
			if cluster {
				blocked := f.planned(t, remove, server.BaseGeneration{BaseGeneration: 1})
				if !planContainsDifference(t, blocked, "placement") {
					t.Fatal("cluster decommission omitted a serving placement")
				}
				attemptInlinePlan(t, f, blocked, 409, "E-RES-002")
				f.exec(t, `UPDATE codename.release_target_states
SET serving_revision_id=NULL,phase='Ready' WHERE org_id=$1 AND placement_id=$2 AND target_id=$3`,
					f.org.String(), projectedPlacement, target.String())
			}
			removed := f.accepted(t, f.planned(t, remove, server.BaseGeneration{BaseGeneration: 1}))
			if removed.Status == nil || removed.Status.Phase != "Succeeded" {
				t.Fatal("target could not be decommissioned after revocation")
			}
			assertFleetDecommissioned(t, f, host, cluster)
		})
	}
}

func seedRevocableNode(t *testing.T, f *imageBinding, cluster bool) (host, target, agent work.ID) {
	t.Helper()
	host, target, agent = newFixtureID(t), newFixtureID(t), newFixtureID(t)
	role, runtime := "workload", "docker"
	var serverID, clusterID any = host.String(), nil
	if cluster {
		role, runtime = "cluster-connector", "kubernetes"
		clusterID, serverID = host.String(), nil
		f.exec(t, "INSERT INTO codename.clusters(org_id,id,name,distribution,api_identity) VALUES($1,$2,'removed-cluster','k3s',sha256('fixture-cluster'))", f.org.String(), clusterID)
		f.exec(t, `INSERT INTO codename.cluster_bindings (org_id,project_id,environment_id,cluster_id,namespace,gateway_namespace,gateway_name,gateway_listener)
VALUES ($1,$2,$3,$4,'fixture','gateways','public','https')`,
			f.org.String(), f.project.String(), f.environment.String(), clusterID)
		f.exec(t, `INSERT INTO codename.cluster_namespace_reservations (org_id,cluster_id,environment_id,namespace,cluster_identity)
VALUES ($1,$2,$3,'fixture',sha256('fixture-cluster'))`, f.org.String(), clusterID, f.environment.String())
	} else {
		f.exec(t, "INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES($1,$2,'removed-host','{workload,edge}','byo')", f.org.String(), serverID)
		f.exec(t, `INSERT INTO codename.volume_claims (org_id,project_id,environment_id,id,name,server_id,size_bytes)
VALUES ($1,$2,$3,$4,'retained-volume',$5,1024)`, f.org.String(), f.project.String(), f.environment.String(), newFixtureID(t).String(), serverID)
	}
	f.exec(t, "INSERT INTO codename.targets(org_id,id,runtime,server_id,cluster_id) VALUES($1,$2,$3,$4,$5)",
		f.org.String(), target.String(), runtime, serverID, clusterID)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require(t, err)
	fingerprint, seal := sha256.Sum256(pub), sha256.Sum256(agent[:])
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	require(t, err)
	f.exec(t, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
		enrollment_generation,trust_generation,approved_at) VALUES($1,$2,$3,ARRAY[$4::codename.agent_role],$5,$6,1,1,now())`,
		f.org.String(), agent.String(), target.String(), role, fingerprint[:], seal[:])
	f.exec(t, `INSERT INTO codename.agent_sealing_keys(org_id,agent_id,enrollment_generation,key_id,public_key)
		VALUES($1,$2,1,sha256($3),$3)`, f.org.String(), agent.String(), seal[:])
	f.exec(t, `INSERT INTO codename.agent_certificates(org_id,agent_id,serial,trust_generation,enrollment_generation,
		certificate_chain_der,issued_at,expires_at,activated_at)
		VALUES($1,$2,$3,1,1,$4,now()-interval '1 minute',now()+interval '1 hour',now())`,
		f.org.String(), agent.String(), agent[:5], der)
	return
}

func attemptInlinePlan(t *testing.T, f *imageBinding, plan server.ChangePlan, status int, code string) {
	t.Helper()
	headers := applyTag(plan)
	if status != 403 && stepUpRequired(plan) {
		headers["Codename-Step-Up"] = f.applyStepUp(t, plan)
	}
	var problem server.Problem
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply", f.bearer,
		server.ApplyInput{}, headers, status, &problem)
	if problem.Code != code {
		t.Fatalf("apply returned %s, want %s", problem.Code, code)
	}
}

func planContainsDifference(t *testing.T, plan server.ChangePlan, component string) bool {
	t.Helper()
	if plan.Status == nil {
		t.Fatal("plan did not have reviewed status")
	}
	return slices.ContainsFunc(plan.Status.Diff, func(difference server.PlanDifference) bool {
		return difference.Path == "/"+component || strings.HasPrefix(difference.Path, "/"+component+"/")
	})
}

func stageRevokedRouteDeletion(t *testing.T, f *imageBinding, host, target, agent work.ID) ports.StepKey {
	t.Helper()
	org, project, env, app := f.org.String(), f.project.String(), f.environment.String(), f.app.String()
	group, route := newFixtureID(t).String(), newFixtureID(t).String()
	f.exec(t, `INSERT INTO codename.placement_groups (org_id,id,name,runtime,edge_server_id)
VALUES ($1,$2,'revoke-group','docker',$3)`, org, group, host.String())
	f.exec(t, `INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime)
VALUES ($1,$2,$3,'docker')`, org, group, target.String())
	f.exec(t, `INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id)
VALUES ($1,$2,$3,$4)`, org, project, env, group)
	tx, err := f.admin.Begin(f.ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = tx.Exec(f.ctx, `INSERT INTO codename.routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,
  exposure_mode,dns_mode,routing_mode,selected_group_id,name,tls_termination)
SELECT $1,$2,$3,$4,id,$5,'revoke-route.example.test','http','edge','manual','single',$6,'revoke-route','edge'
FROM codename.services WHERE org_id=$1 AND application_id=$4 AND name='web'`, org, project, env, app, route, group)
	require(t, err)
	_, err = tx.Exec(f.ctx, `INSERT INTO codename.route_groups (org_id,project_id,environment_id,route_id,group_id)
VALUES($1,$2,$3,$4,$5)`, org, project, env, route, group)
	require(t, err)
	_, err = tx.Exec(f.ctx, `INSERT INTO codename.host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
VALUES ('revoke-route.example.test',$1,$2,$3,'route',1)`, f.installation.String(), org, route)
	require(t, err)
	require(t, tx.Commit(f.ctx))
	plan := f.planned(t, f.envPath+"/routes/"+route+"/delete/plan", server.BaseGeneration{BaseGeneration: 1})
	op := f.accepted(t, plan)
	key := ports.StepKey{OrganizationID: f.org, OperationID: ports.OperationID(op.Metadata.Uid), Step: 1, TrustGeneration: 1}
	seedSignedRouteTarget(t, f, key, route, target, agent)
	return key
}

func seedSignedRouteTarget(t *testing.T, f *imageBinding, key ports.StepKey, route string, target, agent work.ID) {
	t.Helper()
	org, op := f.org.String(), work.ID(key.OperationID).String()
	// This fixture models earlier issued work whose completion was lost.
	f.exec(t, `INSERT INTO codename.operation_steps(org_id,operation_id,step_no,target_id,agent_id,work_digest)
VALUES ($1,$2,9,$3,$4,sha256('earlier route apply'))`, org, op, target.String(), agent.String())
	f.exec(t, `INSERT INTO codename.step_signing_intents(org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,
resource_id,resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES ($1,$2,9,1,1,$3,$4,'edge',$5,1,9,sha256('earlier route apply'),sha256($5::uuid::text::bytea),
'ApplyRoute','earlier route apply',now(),now()+interval '10 seconds',1,1,1,1)`, org, op, target.String(), agent.String(), route)
	f.exec(t, `INSERT INTO codename.signed_envelopes(org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES ($1,$2,9,1,'fixture',decode(repeat('00',64),'hex'))`, org, op)
}

func assertUnrelatedRevocationDoesNotDeleteRoute(t *testing.T, f *imageBinding, worker *postgres.Store, key ports.StepKey, previousHost work.ID) {
	t.Helper()
	other, target, agent := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	org, op := f.org.String(), work.ID(key.OperationID).String()
	f.exec(t, `INSERT INTO codename.servers(org_id,id,name,roles,network_provider)
VALUES($1,$2,'revoked-alternate','{edge}','byo')`, org, other.String())
	f.exec(t, "INSERT INTO codename.targets(org_id,id,runtime,server_id) VALUES($1,$2,'docker',$3)", org, target.String(), other.String())
	f.exec(t, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
enrollment_generation,trust_generation,approved_at,revoked_at)
VALUES($1,$2,$3,'{edge}',sha256('other edge'),sha256('other seal'),1,1,now(),now())`, org, agent.String(), target.String())
	f.exec(t, "UPDATE codename.placement_groups SET edge_server_id=$2 WHERE org_id=$1 AND name='revoke-group'", org, other.String())
	ready, err := worker.ReadyRouteDeletion(f.ctx, key)
	require(t, err)
	if ready != nil {
		t.Fatal("revocation of the new group edge covered the old signed route target")
	}
	var route work.ID
	var digest []byte
	require(t, f.admin.QueryRow(f.ctx, "SELECT subject_id,plan_digest FROM codename.operations WHERE org_id=$1 AND id=$2", org, op).Scan(&route, &digest))
	ref := ports.RouteCompletion{Organization: f.org, Operation: key.OperationID, Route: route, PlanDigest: work.Digest(digest), Generation: 2, Trust: 1}
	if err := f.store.FinalizeRoute(f.ctx, f.installation, ref); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("API finalized deletion without revocation of the signed target: %v", err)
	}
	f.exec(t, "UPDATE codename.placement_groups SET edge_server_id=$2 WHERE org_id=$1 AND name='revoke-group'", org, previousHost.String())
}

func seedClusterPlacement(t *testing.T, f *imageBinding, target work.ID) string {
	t.Helper()
	org, project, env, app := f.org.String(), f.project.String(), f.environment.String(), f.app.String()
	group, placement, release := newFixtureID(t).String(), newFixtureID(t).String(), newFixtureID(t).String()
	var actor, session work.ID
	require(t, f.admin.QueryRow(f.ctx, `SELECT h.user_id::text,h.id::text FROM codename.human_sessions h
JOIN codename.memberships m ON m.user_id=h.user_id WHERE m.org_id=$1 LIMIT 1`, org).
		Scan((*stringID)(&actor), (*stringID)(&session)))
	ref := model.ScopeRef{OrganizationID: f.org, ProjectID: f.project, EnvironmentID: f.environment}
	revision := seedReleaseProcess(t, f.ctx, f.admin, ref, f.app,
		ports.HumanSession{Subject: model.SubjectID(actor), ID: session}).String()
	f.exec(t, "INSERT INTO codename.placement_groups(org_id,id,name,runtime) VALUES($1,$2,'cluster-removal-group','kubernetes')", org, group)
	f.exec(t, "INSERT INTO codename.placement_group_targets(org_id,group_id,target_id,runtime) VALUES($1,$2,$3,'kubernetes')", org, group, target.String())
	f.exec(t, "INSERT INTO codename.placement_group_grants(org_id,project_id,environment_id,group_id) VALUES($1,$2,$3,$4)", org, project, env, group)
	f.exec(t, `INSERT INTO codename.placements(org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
SELECT $1,$2,$3,$4,$5,id,$6,'cluster-removal',1 FROM codename.services
WHERE org_id=$1 AND application_id=$4 AND name='web'`, org, project, env, app, placement, group)
	f.exec(t, `INSERT INTO codename.releases(org_id,project_id,environment_id,application_id,id,revision_id,phase)
VALUES($1,$2,$3,$4,$5,$6,'Ready')`, org, project, env, app, release, revision)
	f.exec(t, `INSERT INTO codename.release_target_states(org_id,project_id,environment_id,application_id,release_id,
placement_id,target_id,serving_revision_id,phase,observed_generation,observed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'Ready',1,now())`, org, project, env, app, release, placement, target.String(), revision)
	return placement
}

func assertRevokedRouteDeletion(t *testing.T, f *imageBinding, worker *postgres.Store, key ports.StepKey) {
	t.Helper()
	ready, err := worker.ReadyRouteDeletion(f.ctx, key)
	require(t, err)
	if ready == nil {
		t.Fatal("approved route did not reach CP-only cleanup")
	}
	require(t, f.store.FinalizeRoute(f.ctx, f.installation, *ready))
	// The worker can resume after an API commit even though the route is gone.
	replay, err := worker.ReadyRouteDeletion(f.ctx, key)
	require(t, err)
	if replay == nil || *replay != *ready {
		t.Fatal("the worker could not resume the committed CP-only cleanup")
	}
	require(t, f.store.FinalizeRoute(f.ctx, f.installation, *replay))
	require(t, worker.FinishFinalizedRoute(f.ctx, key, *replay))
	var audited, signed bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT EXISTS (SELECT FROM codename.audit_events WHERE (org_id,operation_id)=($1,$2)
               AND action='route.approved-finalized' AND safe_fields->>'nodeCleanupRequired'='true'),
       EXISTS (SELECT FROM codename.signed_envelopes WHERE (org_id,operation_id,step_no)=($1,$2,1))`,
		f.org.String(), work.ID(key.OperationID).String()).Scan(&audited, &signed))
	if !audited || signed {
		t.Fatal("CP-only route cleanup did not leave an audit or requested a node signature")
	}
}

func assertRevocationRows(t *testing.T, f *imageBinding, agent, plan work.ID, compromised bool) {
	t.Helper()
	var revoked, revokedCert, recorded bool
	require(t, f.admin.QueryRow(f.ctx, `
SELECT a.revoked_at IS NOT NULL AND k.revoked_at=a.revoked_at, c.revoked_at IS NOT NULL,
	   EXISTS(SELECT FROM codename.revocations r WHERE r.org_id=a.org_id AND r.subject_type='agent' AND r.subject_id=a.id
		       AND r.occurred_at=a.revoked_at AND r.proof_digest=p.plan_digest)
       AND EXISTS(SELECT FROM codename.audit_events au WHERE au.org_id=a.org_id AND au.action='agent.revoke' AND au.safe_fields->>'agentId'=a.id::text)
FROM codename.agents a JOIN codename.agent_sealing_keys k ON (k.org_id,k.agent_id)=(a.org_id,a.id)
JOIN codename.agent_certificates c ON (c.org_id,c.agent_id)=(a.org_id,a.id)
JOIN codename.change_plans p ON p.org_id=a.org_id AND p.id=$3
WHERE a.org_id=$1 AND a.id=$2`, f.org.String(), agent.String(), plan.String()).Scan(&revoked, &revokedCert, &recorded))
	if !revoked || !recorded || revokedCert != compromised {
		t.Fatal("atomic revocation state and authorization trail did not match the plan")
	}
}

func assertFleetDecommissioned(t *testing.T, f *imageBinding, host work.ID, cluster bool) {
	t.Helper()
	if cluster {
		var view server.Cluster
		f.call(t, false, "GET", f.orgPath+"/clusters/"+host.String(), f.bearer, nil, 200, &view)
		if view.Status == nil || view.Status.Phase != server.CommonPhaseDecommissioned {
			t.Fatal("cluster status did not show decommission")
		}
		var reservations, bindings int
		require(t, f.admin.QueryRow(f.ctx, `
SELECT (SELECT count(*) FROM codename.cluster_namespace_reservations WHERE (org_id,cluster_id)=($1,$2)),
       (SELECT count(*) FROM codename.cluster_bindings WHERE (org_id,cluster_id)=($1,$2))`,
			f.org.String(), host.String()).Scan(&reservations, &bindings))
		if reservations != 0 || bindings != 1 {
			t.Fatal("decommission did not release the namespace while retaining the binding")
		}
		human, err := model.NewSubject(model.SubjectID(f.subject), model.SubjectHuman)
		require(t, err)
		scope, err := model.NewTenantScope(human, work.ScopeOrganization, model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org})
		require(t, err)
		_, err = f.store.ClusterVerification(f.ctx, scope, host, time.Now().Add(-time.Minute))
		expectCode(t, err, errcode.RES001)
		return
	}
	var view server.Server
	f.call(t, false, "GET", f.orgPath+"/servers/"+host.String(), f.bearer, nil, 200, &view)
	if view.Status == nil || view.Status.Phase != server.CommonPhaseDecommissioned {
		t.Fatal("server status did not show decommission")
	}
	var claims int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.volume_claims WHERE (org_id,server_id)=($1,$2)",
		f.org.String(), host.String()).Scan(&claims))
	if claims != 1 {
		t.Fatal("decommission did not retain the server's volume claim")
	}
}
