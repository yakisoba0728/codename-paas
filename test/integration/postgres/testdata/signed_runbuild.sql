\set ORG '00000000-0000-4000-8000-00000000000a'
\set ISSUER '00000000-0000-4000-8000-0000000000a1'
\set APP '00000000-0000-4000-8000-0000000000a8'
\set PLAN '00000000-0000-4000-8000-0000000000a9'
\set TOKEN '00000000-0000-4000-8000-000000000030'
\set OPERATION '00000000-0000-4000-8000-000000000031'
\set SOURCE '00000000-0000-4000-8000-000000000033'
\set KEY '00000000-0000-4000-8000-000000000035'
\set HOOK '00000000-0000-4000-8000-000000000036'
\set KEYREF '00000000-0000-4000-8000-000000000037'
\set HOOKREF '00000000-0000-4000-8000-000000000038'
\set SERVER '00000000-0000-4000-8000-000000000039'
\set TARGET '00000000-0000-4000-8000-00000000003a'
\set AGENT '00000000-0000-4000-8000-00000000003b'
\set ARTIFACT '00000000-0000-4000-8000-00000000003c'
\set REGISTRY '00000000-0000-4000-8000-00000000003d'
\set PUSHREF '00000000-0000-4000-8000-00000000003e'
\set PUSH '00000000-0000-4000-8000-00000000003f'
\set HOLDER '00000000-0000-4000-8000-000000000040'
SET search_path = codename, pg_catalog;

UPDATE installations SET issuance_locked=false;
INSERT INTO api_tokens (org_id,id,issued_by,kind,scope_names,max_risk,toolsets,credential_generation,trust_generation,expires_at)
VALUES (:ORG,:TOKEN,:ISSUER,'ai','{plans:apply}','change','{deploy}',1,1,now()+interval '1 hour');
INSERT INTO secret_refs (org_id,id,secret_key,delivery_mode)
VALUES (:ORG,:KEYREF,'BUILD_KEY','file'),(:ORG,:HOOKREF,'BUILD_HOOK','file'),(:ORG,:PUSHREF,'BUILD_PUSH','file');
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose)
VALUES (:ORG,:KEYREF,:KEY,1,'source-key'),(:ORG,:HOOKREF,:HOOK,1,'webhook'),(:ORG,:PUSHREF,:PUSH,1,'registry-push');
INSERT INTO source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,
    private_key_version_id,webhook_secret_version_id)
VALUES (:ORG,:SOURCE,'build-source','1','12','34','main',:KEY,:HOOK);
INSERT INTO registry_accounts (org_id,id,name,origin,repository,push_version_id)
VALUES (:ORG,:REGISTRY,'build-registry','https://example.invalid','build',:PUSH);
UPDATE applications SET source_id=:SOURCE,registry_id=:REGISTRY,
    spec='{"source":{"git":{"url":"https://github.com/example/build","context":"."}},"build":{"dockerfile":"Dockerfile"}}'
WHERE (org_id,id)=(:ORG,:APP);
-- SourceRevision.Source is encoded as 16 bytes in the approved snapshot.
UPDATE change_plans SET phase='Applied',actor_id=:TOKEN,actor_kind='ai',
    typed_input=jsonb_build_object('git',jsonb_build_object('sourceSha',repeat('a',40))),
    runbuild_source=jsonb_build_object(
        'Git',jsonb_build_object('Generation',1,'Repository',34,'Installation',12,'AppKey',:KEY::text,
            'Revision',jsonb_build_object('Source',ARRAY(SELECT get_byte(uuid_send(:SOURCE::uuid),i) FROM generate_series(0,15) i ORDER BY i),'Ref','refs/heads/main','Commit',repeat('a',40)),
            'ClaimedURL','https://github.com/example/build','Build',jsonb_build_object('Context','.','Dockerfile','Dockerfile')),
        'Registry',:REGISTRY::text,'RegistryGeneration',1,'Repository','https://example.invalid/build','PushCredential',:PUSH::text)
WHERE (org_id,id)=(:ORG,:PLAN);
INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
    scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,:OPERATION,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,
    'environment','managed',:TOKEN,trust_generation,base_policy_generation FROM change_plans WHERE (org_id,id)=(:ORG,:PLAN);
INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,
    authority,principal_user_id,principal_token_id)
SELECT org_id,id,policy_generation,subject_id,:ISSUER,plan_digest,authority,:ISSUER,:TOKEN
FROM operations WHERE (org_id,id)=(:ORG,:OPERATION);

INSERT INTO servers (org_id,id,name,roles,network_provider) VALUES (:ORG,:SERVER,'test-builder','{builder}','byo');
INSERT INTO targets (org_id,id,runtime,server_id) VALUES (:ORG,:TARGET,'docker',:SERVER);
INSERT INTO agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
VALUES (:ORG,:AGENT,:TARGET,'{builder}',sha256('builder-key'),sha256('builder-delivery-key'),1,1,now());
INSERT INTO operation_steps (org_id,operation_id,step_no,attempt,work_digest,target_id,agent_id,lease_holder,lease_fence,lease_expires_at)
VALUES (:ORG,:OPERATION,1048576,1,sha256('build-work'),:TARGET,:AGENT,:HOLDER,1,now()+interval '2 minutes');
INSERT INTO resource_fences (org_id,target_id,resource_id,resource_generation,fence_token,work_digest)
VALUES (:ORG,:TARGET,:ARTIFACT,1,1,sha256('build-work'));
INSERT INTO step_signing_intents (org_id,operation_id,step_no,sequence_no,attempt,target_id,agent_id,role,resource_id,
    resource_generation,resource_fence,work_digest,nonce,authorized_action,canonical_input,issued_at,expires_at,
    policy_generation,enrollment_generation,trust_generation,lease_fence)
VALUES (:ORG,:OPERATION,1048576,1,1,:TARGET,:AGENT,'builder',:ARTIFACT,1,1,sha256('build-work'),
    sha256('build-nonce'),'RunBuild','build',now(),now()+interval '1 minute',1,1,1,1);
INSERT INTO signed_envelopes (org_id,operation_id,step_no,sequence_no,key_id,signature)
VALUES (:ORG,:OPERATION,1048576,1,'fixture-key',decode(repeat('aa',64),'hex'));
