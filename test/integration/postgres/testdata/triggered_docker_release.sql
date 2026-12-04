\set ORG '00000000-0000-4000-8000-00000000000a'
\set PROJECT '00000000-0000-4000-8000-0000000000a2'
\set ENV '00000000-0000-4000-8000-0000000000a3'
\set APP '00000000-0000-4000-8000-0000000000a8'
\set AGENT '00000000-0000-4000-8000-0000000000a6'
\set TARGET '00000000-0000-4000-8000-0000000000a5'
\set PLACEMENT '00000000-0000-4000-8000-0000000000e4'
\set ARTIFACT '00000000-0000-4000-8000-0000000000e7'
\set ACTOR '00000000-0000-4000-8000-000000000030'
\set OPERATION '00000000-0000-4000-8000-000000000031'
\set PLAN '00000000-0000-4000-8000-000000000032'
\set SOURCE '00000000-0000-4000-8000-000000000033'
\set OBSERVATION '00000000-0000-4000-8000-000000000034'
\set KEY '00000000-0000-4000-8000-000000000035'
\set HOOK '00000000-0000-4000-8000-000000000036'
\set KEYREF '00000000-0000-4000-8000-000000000037'
\set HOOKREF '00000000-0000-4000-8000-000000000038'
\set BUILDER '00000000-0000-4000-8000-000000000039'
\set BUILDTARGET '00000000-0000-4000-8000-00000000003a'
\set BUILDAGENT '00000000-0000-4000-8000-00000000003b'
\set EVIDENCE '00000000-0000-4000-8000-00000000003c'
\set REVISION '00000000-0000-4000-8000-00000000003d'
SET search_path = codename, pg_catalog;

UPDATE installations SET issuance_locked=false;
INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode)
VALUES (:ORG,:KEYREF,'TRIGGER_KEY','file'),(:ORG,:HOOKREF,'TRIGGER_HOOK','file');
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose)
VALUES (:ORG,:KEYREF,:KEY,1,'source-key'),(:ORG,:HOOKREF,:HOOK,1,'webhook');
INSERT INTO source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,
    private_key_version_id,webhook_secret_version_id)
VALUES (:ORG,:SOURCE,'release-source','1','12','34','main',:KEY,:HOOK);
INSERT INTO trigger_observations (org_id,id,source_id,source_ref,observed_sha,observed_at,transition_no)
VALUES (:ORG,:OBSERVATION,:SOURCE,'refs/heads/main',repeat('a',40),now(),1);
UPDATE applications SET source_id=:SOURCE, generation=2,
    spec=jsonb_set(spec,'{source}','{"git":{"url":"https://github.com/example/release","ref":"main"}}')
WHERE id=:APP;
INSERT INTO change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
    input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,runbuild_source,base_generation,
    base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES (:ORG,:PLAN,:PROJECT,:ENV,:ACTOR,'trigger','planAppDeploy','application',:APP,
    sha256('git-input'),sha256('git-diff'),sha256('git-plan'),jsonb_build_object('application',:APP::text,'head',jsonb_build_object('Ref','refs/heads/main','Commit',repeat('a',40))),
    '[]',jsonb_build_object('Git',jsonb_build_object('Generation',1,'Repository',34,'Installation',12,'AppKey',:KEY::text),
        'RegistryGeneration',1,'Repository','https://example.invalid/cn-r3a-fixture'),
    1,1,1,'change','rebuild',1,'Applied',now()+interval '15 minutes');
INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
    scope_kind,authority,authority_ref,trigger_ref,trust_generation,policy_generation)
VALUES (:ORG,:OPERATION,:PROJECT,:ENV,:PLAN,sha256('git-plan'),:ACTOR,'application',:APP,'planAppDeploy',
    'environment','github-trigger',:OBSERVATION,:OBSERVATION,1,1);
INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority)
VALUES (:ORG,:OPERATION,1,:APP,:ACTOR,sha256('git-plan'),'github-trigger');
INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES (:ORG,:BUILDER,'release-builder','{builder}','byo');
INSERT INTO targets (org_id,id,runtime,server_id) VALUES (:ORG,:BUILDTARGET,'docker',:BUILDER);
INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES (:ORG,:BUILDAGENT,:BUILDTARGET,'{builder}',sha256('builder-key'),sha256('builder-delivery-key'),1,1,now());
INSERT INTO operation_steps (org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id,completed_at)
VALUES (:ORG,:OPERATION,1048576,1,sha256('build-work'),:BUILDTARGET,:BUILDAGENT,now());
INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
    resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
    policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES (:ORG,:OPERATION,1048576,1,1,:BUILDTARGET,:BUILDAGENT,'builder',:ARTIFACT,1,1,sha256('build-work'),
    sha256('nonce'),'RunBuild','build',now(),now()+interval '1 minute',1,1,1,1);
INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES (:ORG,:OPERATION,1048576,1,'fixture-key',decode(repeat('aa',64),'hex'));
INSERT INTO work_receipts (org_id,operation_id,step_no,work_digest,sequence_no,attempt,agent_id,target_id,phase,
    observed_generation,report_counter,report_content_digest,report_digest,report_signing_bytes,report_key_id,report_signature)
VALUES (:ORG,:OPERATION,1048576,sha256('build-work'),1,1,:BUILDAGENT,:BUILDTARGET,'Completed',1,1,
    sha256('body'),sha256('receipt'),'receipt','fixture-key',decode(repeat('aa',64),'hex'));
INSERT INTO verified_builder_evidence (org_id,id,source_id,operation_id,step_no,sequence_no,approved_ref,verified_commit,image_digest)
SELECT :ORG,:EVIDENCE,:SOURCE,:OPERATION,1048576,1,'refs/heads/main',repeat('a',40),digest
FROM artifact_submissions WHERE id=:ARTIFACT;
INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,
    source_sha,origin_operation_id,origin_plan_id,verified_build_ref)
SELECT :ORG,:PROJECT,:ENV,:APP,:REVISION,sha256('git-spec'),spec,repeat('a',40),:OPERATION,:PLAN,:EVIDENCE
FROM applications WHERE id=:APP;
INSERT INTO revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
VALUES (:ORG,:PROJECT,:ENV,:APP,:REVISION,:ARTIFACT);
INSERT INTO releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,phase)
VALUES (:ORG,:PROJECT,:ENV,:APP,:OPERATION,:REVISION,2,'Pending');
INSERT INTO release_placements (org_id,project_id,environment_id,application_id,release_id,placement_id)
VALUES (:ORG,:PROJECT,:ENV,:APP,:OPERATION,:PLACEMENT);
UPDATE operations SET release_id=:OPERATION WHERE id=:OPERATION;
