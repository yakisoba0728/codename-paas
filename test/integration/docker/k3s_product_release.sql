INSERT INTO codename.change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,'RELEASE_PLAN',p.project_id,p.environment_id,p.actor_id,p.actor_kind,'planAppDeploy',p.subject_kind,'00000000-0000-4000-8000-0000000001d0',
p.input_digest,p.diff_digest,sha256('RELEASE_PLAN'::bytea),
jsonb_build_object('baseGeneration',1,'placementRefs',jsonb_build_array('00000000-0000-4000-8000-0000000001c5'),
    'oci',jsonb_build_object('digest','sha256:IMG_HEX','registryRef','00000000-0000-4000-8000-0000000001c6')),
'[]',p.base_generation,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM codename.change_plans p WHERE p.id='00000000-0000-4000-8000-0000000000a9';
INSERT INTO codename.plan_index VALUES ('RELEASE_PLAN','00000000-0000-4000-8000-00000000000a');
INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,'RELEASE_OPERATION',project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',
    '00000000-0000-4000-8000-0000000000df',1,1
FROM codename.change_plans WHERE id='RELEASE_PLAN';
INSERT INTO codename.operation_index(id,org_id) VALUES ('RELEASE_OPERATION','00000000-0000-4000-8000-00000000000a');
INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT org_id,id,1,subject_id,actor_id,plan_digest,'managed',actor_id,'00000000-0000-4000-8000-0000000000df'
FROM codename.operations WHERE id='RELEASE_OPERATION';
INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id)
SELECT o.org_id,o.project_id,o.environment_id,o.subject_id,'RELEASE_REVISION',sha256('RELEASE_REVISION'::bytea),app.spec,o.id,o.plan_id
FROM codename.operations o JOIN codename.applications app ON (app.org_id,app.id)=(o.org_id,o.subject_id) WHERE o.id='RELEASE_OPERATION';
INSERT INTO codename.revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
SELECT org_id,project_id,environment_id,application_id,id,'00000000-0000-4000-8000-0000000001c7'
FROM codename.revisions WHERE id='RELEASE_REVISION';
INSERT INTO codename.releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,phase)
SELECT org_id,project_id,environment_id,application_id,'RELEASE_OPERATION',id,RELEASE_GENERATION,'Pending'
FROM codename.revisions WHERE id='RELEASE_REVISION';
INSERT INTO codename.release_placements (org_id,project_id,environment_id,application_id,release_id,placement_id)
SELECT org_id,project_id,environment_id,application_id,'RELEASE_OPERATION',id
FROM codename.placements WHERE id='00000000-0000-4000-8000-0000000001c5';
UPDATE codename.operations SET release_id=id WHERE id='RELEASE_OPERATION';
UPDATE codename.applications SET generation=RELEASE_GENERATION WHERE id='00000000-0000-4000-8000-0000000001d0';
