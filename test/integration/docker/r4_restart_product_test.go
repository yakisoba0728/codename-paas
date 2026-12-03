//go:build integration

package docker_test

const r4RestartOperation = "00000000-0000-4000-8000-0000000000b1"

func (f *r2Fixture) publishR4Restart(release string) {
	f.t.Helper()
	const plan = "00000000-0000-4000-8000-0000000000b0"
	const placement = "00000000-0000-4000-8000-0000000000e4"
	f.sql(`UPDATE placements SET issued_restart_ordinal=1 WHERE id=$1`, placement)
	f.sql(`INSERT INTO change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.actor_id,p.actor_kind,'planAppRestart',p.subject_kind,p.subject_id,
p.input_digest,p.diff_digest,sha256('restart-plan'::bytea),'{"baseGeneration":1}',
jsonb_build_array(jsonb_build_object('Changes',jsonb_build_array(jsonb_build_object(
    'Placement',$2::text,'Target',$3::text,'Revision',r.revision_id,'Before',0,'After',1,'Interruption','')))),
p.base_generation,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM operations o JOIN releases r ON (r.org_id,r.id)=(o.org_id,o.release_id)
JOIN change_plans p ON (p.org_id,p.id)=(o.org_id,o.plan_id) WHERE o.id=$4`, plan, placement, r2Target, release)
	f.sql(`INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.id,p.plan_digest,p.actor_id,p.subject_kind,p.subject_id,p.action,
'environment',o.authority,o.authority_ref,o.trust_generation,o.policy_generation
FROM change_plans p JOIN operations o ON o.org_id=p.org_id WHERE p.id=$2 AND o.id=$3`, r4RestartOperation, plan, release)
	f.sql(`INSERT INTO approved_restart_steps (org_id, plan_id, plan_digest, step_no, placement_id, target_id,
revision_id, previous_ordinal, issued_ordinal, interrupts)
SELECT p.org_id,p.id,p.plan_digest,0,$1,$2,r.revision_id,0,1,false
FROM change_plans p JOIN releases r ON r.org_id=p.org_id WHERE p.id=$3 AND r.id=$4`, placement, r2Target, plan, release)
	f.sql("INSERT INTO operation_index(id,org_id) VALUES ($1,$2)", r4RestartOperation, r2Org)
	f.sql(`INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT a.org_id,o.id,a.policy_generation,a.subject_id,a.authorized_by,o.plan_digest,a.authority,a.principal_user_id,a.principal_session_id
FROM operations o JOIN operation_authorizations a ON a.org_id=o.org_id WHERE o.id=$1 AND a.operation_id=$2`, r4RestartOperation, release)
	f.approveR4Shift(r4RestartOperation)
	f.publishOperationStep(r4RestartOperation, "00000000-0000-4000-8000-0000000000b2", 1)
}
