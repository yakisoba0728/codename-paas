INSERT INTO codename.human_sessions (id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at)
VALUES ('00000000-0000-4000-8000-0000000000df','00000000-0000-4000-8000-0000000000a1',sha256('session'::bytea),1,1,now(),now(),now(),now()+interval '1 hour');

INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e1','registry','https://example.invalid','REPO');
INSERT INTO codename.services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e2','service','singleton','{"port":8080}');
INSERT INTO codename.placement_groups (org_id,id,name,runtime)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e3','group-a','docker');
INSERT INTO codename.placement_group_grants (org_id,project_id,environment_id,group_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000e3');
INSERT INTO codename.placement_group_targets (org_id,group_id,target_id,runtime)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e3','00000000-0000-4000-8000-0000000000a5','docker');
INSERT INTO codename.placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e4','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-0000000000e3','primary',1);
INSERT INTO codename.runtime_reservations (org_id,target_id,id,cpu_millicores,memory_bytes)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000000e5',100,16777216);
INSERT INTO codename.assignments (org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e6','00000000-0000-4000-8000-0000000000e4','00000000-0000-4000-8000-0000000000e3',1,'00000000-0000-4000-8000-0000000000a4','00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000000e5');
INSERT INTO codename.artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e7','00000000-0000-4000-8000-0000000000e1',decode('IMG_HEX','hex'),'{linux/amd64}');
UPDATE codename.change_plans SET phase='Applied',typed_input='{"baseGeneration":1,"placementRefs":["00000000-0000-4000-8000-0000000000e4"],"oci":{"digest":"sha256:IMG_HEX","registryRef":"00000000-0000-4000-8000-0000000000e1"}}';
INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,'00000000-0000-4000-8000-0000000000f1',project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed','00000000-0000-4000-8000-0000000000df',1,1 FROM codename.change_plans;
INSERT INTO codename.operation_index (id,org_id)
SELECT id,org_id FROM codename.operations;
INSERT INTO codename.operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,principal_user_id,principal_session_id)
SELECT org_id,id,1,subject_id,actor_id,plan_digest,'managed',actor_id,'00000000-0000-4000-8000-0000000000df' FROM codename.operations;
INSERT INTO codename.revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e8',sha256('fixture'::bytea),'{"port":8080,"repository":"REPO"}','00000000-0000-4000-8000-0000000000f1','00000000-0000-4000-8000-0000000000a9');
INSERT INTO codename.revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000e8','00000000-0000-4000-8000-0000000000e7');
