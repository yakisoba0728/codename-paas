-- QA4-R3: R2 seed2.sql을 한 거래로 묶고 assignments.group_id(c7)를 넣는다(개정 DDL의 상호 지연 FK·NOT NULL). 그 밖의 값은 R2와 같다.
BEGIN;
SET search_path = codename, pg_catalog;
\set A '''00000000-0000-4000-8000-00000000000a'''
\set I '''00000000-0000-4000-8000-000000000001'''
\set d32 '''\\xabababababababababababababababababababababababababababababababab'''
\set e32 '''\\xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'''
INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000c3','web','replicated','{}');
INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES (:A,'00000000-0000-4000-8000-0000000000c4','srv-a2','{workload}','byo');
INSERT INTO targets (org_id,id,runtime,server_id) VALUES (:A,'00000000-0000-4000-8000-0000000000c5','docker','00000000-0000-4000-8000-0000000000c4');
INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at) VALUES
  (:A,'00000000-0000-4000-8000-0000000000c6','00000000-0000-4000-8000-0000000000c5','{workload}',:e32,:e32,1,1,now());
INSERT INTO placement_groups (org_id,id,name,runtime) VALUES (:A,'00000000-0000-4000-8000-0000000000c7','pg-a','docker');
INSERT INTO placement_group_targets VALUES (:A,'00000000-0000-4000-8000-0000000000c7','00000000-0000-4000-8000-0000000000a5','docker');
INSERT INTO placement_group_grants VALUES (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000c7');
INSERT INTO placements (org_id,project_id,environment_id,application_id,id,service_id,group_id,name,desired_replicas) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000c8','00000000-0000-4000-8000-0000000000c3','00000000-0000-4000-8000-0000000000c7','main',1);
INSERT INTO runtime_reservations (org_id,target_id,id,cpu_millicores,memory_bytes) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000000c9',100,1000),
  (:A,'00000000-0000-4000-8000-0000000000c5','00000000-0000-4000-8000-0000000000ca',100,1000);
INSERT INTO assignments (org_id,project_id,environment_id,application_id,id,placement_id,group_id,slot,server_id,target_id,reservation_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000cb','00000000-0000-4000-8000-0000000000c8','00000000-0000-4000-8000-0000000000c7',1,'00000000-0000-4000-8000-0000000000a4','00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000000c9');
INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000cc',:d32,'{"image":"good@sha256:aa"}','00000000-0000-4000-8000-0000000000fe','00000000-0000-4000-8000-0000000000a9');
INSERT INTO releases (org_id,project_id,environment_id,application_id,id,revision_id,phase) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000cd','00000000-0000-4000-8000-0000000000cc','Ready');
INSERT INTO release_placements VALUES (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000cd','00000000-0000-4000-8000-0000000000c8');
INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000c3','00000000-0000-4000-8000-0000000000ce','app.example.test','http','edge','manual','single','00000000-0000-4000-8000-0000000000c7');
INSERT INTO host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation) VALUES
  ('app.example.test',:I,:A,'00000000-0000-4000-8000-0000000000ce','route',1);
INSERT INTO revocations (org_id,sequence,subject_type,subject_id,trust_generation,proof_digest) VALUES (:A,1,'token','00000000-0000-4000-8000-0000000000f2',1,:d32);
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose) VALUES (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000cf',4,'backup');
INSERT INTO backup_destinations (org_id,id,installation_id,name,endpoint,bucket,credential_version_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000d3',:I,'dest-a','https://s3.example.test','bucket-a','00000000-0000-4000-8000-0000000000cf');
INSERT INTO operation_steps (org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000fe',1,1,:d32,'00000000-0000-4000-8000-0000000000a5','00000000-0000-4000-8000-0000000000a6');
COMMIT;
