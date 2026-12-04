-- 격리 DB의 0001 Up과 QA4 seed.sql 적용 뒤 실행한다.
DO $checks$
DECLARE
    item record;
    writer_count integer;
    missing_writer_reads text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('H1','enrollments','phase'), ('H1','enrollments','request_approved_by'),
        ('H2','agents','approved_roles'), ('H2','agents','public_key_fingerprint'),
        ('H2','agents','delivery_public_key'), ('H15','agents','trust_generation'),
        ('H15','enrollments','trust_generation'), ('H16','applications','spec'),
        ('H16','applications','spec_digest'), ('BP-003','agent_progress_checkpoints','counter'),
        ('BP-003','api_tokens','revoked_at'), ('BP-003','human_sessions','revoked_at')
    ) AS x(id, relation, field)
    LOOP
        IF has_column_privilege('codename_worker','codename.' || item.relation,item.field,'UPDATE') THEN
            RAISE EXCEPTION '% worker writable: %.%', item.id, item.relation, item.field;
        END IF;
        RAISE NOTICE '% 거부: %.%', item.id, item.relation, item.field;
    END LOOP;
    FOR item IN SELECT * FROM (VALUES
        ('H7','change_plans'), ('H7','operations'), ('H9','revisions'),
        ('BP-002','operation_authorizations'), ('BP-002','trigger_observations'),
        ('BP-002','scheduled_actions'), ('BP-001','enrollment_decisions'),
        ('BP-003','agent_progress_checkpoints')
    ) AS x(id, relation)
    LOOP
        IF has_any_column_privilege('codename_worker','codename.' || item.relation,'INSERT') THEN
            RAISE EXCEPTION '% worker insertable: %', item.id, item.relation;
        END IF;
        RAISE NOTICE '% 거부: % INSERT', item.id, item.relation;
    END LOOP;
    FOR item IN SELECT * FROM (VALUES
        ('agent_progress_checkpoints','counter'),
        ('api_tokens','revoked_at'), ('memberships','revoked_at'),
        ('users','disabled_at'), ('human_sessions','revoked_at'),
        ('enrollment_decisions','csr_fingerprint'), ('trigger_observations','observed_sha'),
        ('change_plans','typed_input')
    ) AS x(relation, field)
    LOOP
        IF NOT has_column_privilege('codename_signer','codename.' || item.relation,item.field,'SELECT') THEN
            RAISE EXCEPTION 'signer missing independent input: %.%', item.relation, item.field;
        END IF;
    END LOOP;
    IF has_any_column_privilege('codename_signer','codename.secret_payloads','SELECT')
        OR has_any_column_privilege('codename_signer','codename.approvals','UPDATE')
        OR has_table_privilege('codename_api','codename.rate_buckets','DELETE')
        OR has_column_privilege('codename_api','codename.tailnet_join_material','token_version_id','SELECT')
        OR NOT has_column_privilege('codename_api','codename.tailnet_join_material','claimed_at','SELECT')
        OR has_any_column_privilege('codename_worker','codename.agent_enrollment_challenges','SELECT, INSERT, UPDATE')
        OR NOT has_column_privilege('codename_signer','codename.agent_enrollment_challenges','consumed_at','UPDATE')
        OR has_column_privilege('codename_signer','codename.agent_enrollment_challenges','nonce','UPDATE')
        OR NOT has_column_privilege('codename_signer','codename.agent_certificates','overlap_until','UPDATE')
        OR NOT has_column_privilege('codename_worker','codename.operation_steps','provider_attempt','UPDATE')
        OR has_column_privilege('codename_api','codename.operation_steps','provider_attempt','UPDATE')
        OR NOT has_table_privilege('codename_worker','codename.receipt_inbox','DELETE')
        OR NOT has_column_privilege('codename_worker','codename.receipt_inbox','processed_at','UPDATE')
        OR has_column_privilege('codename_worker','codename.receipt_inbox','frame','UPDATE')
        OR has_column_privilege('codename_worker','codename.api_tokens','ip_allowlist','SELECT')
        OR has_column_privilege('codename_signer','codename.api_tokens','ip_allowlist','SELECT')
        OR (has_any_column_privilege('codename_api','codename.confirmation_consumptions','UPDATE') OR has_table_privilege('codename_api','codename.confirmation_consumptions','DELETE'))
        OR (has_any_column_privilege('codename_gateway','codename.receipt_inbox','SELECT, UPDATE') OR has_table_privilege('codename_gateway','codename.receipt_inbox','DELETE'))
        OR NOT has_column_privilege('codename_gateway','codename.receipt_inbox','frame','INSERT')
        OR has_any_column_privilege('codename_api','codename.webhook_deliveries','SELECT, UPDATE')
        OR NOT has_column_privilege('codename_api','codename.webhook_deliveries','raw_body','INSERT')
    THEN RAISE EXCEPTION 'restricted role boundary'; END IF;
    IF EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='codename' AND r.rolname <> 'codename_migrator')
       OR EXISTS (SELECT FROM pg_roles WHERE rolname IN ('codename_api','codename_worker','codename_signer','codename_gateway','codename_recovery')
        AND (rolbypassrls OR rolsuper OR rolcanlogin OR rolinherit))
       OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='codename' AND c.relkind='v' AND NOT coalesce(c.reloptions @> ARRAY['security_invoker=true'],false))
       OR EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='codename' AND p.prosecdef)
       OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='codename' AND c.relkind='r' AND NOT (c.relrowsecurity AND c.relforcerowsecurity))
    THEN RAISE EXCEPTION 'migration role, RLS or SQL object boundary'; END IF;
    SELECT count(*), string_agg(format('%I on %I', r.rolname, c.relname), ', ') FILTER (WHERE
        NOT has_any_column_privilege(r.oid, c.oid, 'SELECT') OR NOT EXISTS (
            SELECT FROM pg_policy p WHERE p.polrelid = c.oid AND p.polpermissive
                AND p.polcmd IN ('r', '*') AND (r.oid = ANY(p.polroles) OR 0 = ANY(p.polroles))))
    INTO writer_count, missing_writer_reads
    FROM pg_class c CROSS JOIN pg_roles r
    WHERE c.relnamespace = 'codename'::regnamespace AND c.relkind = 'r'
        AND r.rolname IN ('codename_api','codename_worker','codename_gateway','codename_signer','codename_recovery')
        AND (has_any_column_privilege(r.oid, c.oid, 'UPDATE') OR has_table_privilege(r.oid, c.oid, 'DELETE'));
    IF NOT EXISTS (SELECT FROM pg_policy
        WHERE polrelid='codename.enrollment_token_index'::regclass
            AND polname='enrollment_id_lookup'
            AND pg_get_expr(polqual,polrelid) LIKE '%org_id%app.org_id%lookup_enrollment%') THEN
        RAISE EXCEPTION '등록 토큰 색인의 조직과 등록 ID 결속 누락';
    END IF;
    IF missing_writer_reads IS NOT NULL THEN
        RAISE EXCEPTION '조건부 쓰기 SELECT 권한 또는 RLS 정책 누락: %', missing_writer_reads;
    END IF;
    RAISE NOTICE '조건부 쓰기 역할·표 %건의 SELECT 권한과 정책 확인', writer_count;
    FOR item IN SELECT * FROM (VALUES
        ('users','disabled_at'), ('memberships','revoked_at'), ('project_grants','revoked_at'),
        ('api_tokens','revoked_at'), ('agents','revoked_at'), ('agent_certificates','revoked_at'),
        ('confirmation_tokens','revoked_at'), ('enrollments','revoked_at'),
        ('human_sessions','revoked_at'), ('agent_sealing_keys','revoked_at'), ('secret_versions','revoked_at')
    ) AS x(relation, field)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_policy p
            WHERE p.polrelid = ('codename.' || item.relation)::regclass
                AND NOT p.polpermissive AND p.polcmd = 'w'
                AND p.polroles = ARRAY['codename_recovery'::regrole::oid]
                AND pg_get_expr(p.polqual, p.polrelid) = format('(%I IS NULL)', item.field)
                AND pg_get_expr(p.polwithcheck, p.polrelid) = format('(%I IS NOT NULL)', item.field)
        ) THEN
            RAISE EXCEPTION '복구 폐기 덮어쓰기 금지 정책 누락: %.%', item.relation, item.field;
        END IF;
    END LOOP;
END
$checks$;

CREATE SCHEMA qa4;
GRANT USAGE ON SCHEMA qa4 TO codename_api, codename_worker, codename_signer, codename_gateway, codename_recovery;
CREATE FUNCTION qa4.expect_denied(label text, statement text, sqlstate_expected text DEFAULT '42501')
RETURNS void LANGUAGE plpgsql AS $denial$
BEGIN
    EXECUTE statement;
    RAISE EXCEPTION '% 권한 경계가 요청을 허용함', label;
EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE <> sqlstate_expected THEN RAISE; END IF;
    RAISE NOTICE '%: % 거부', label, SQLSTATE;
END
$denial$;

BEGIN;
INSERT INTO codename.enrollment_token_index (token_mac, org_id, enrollment_id)
SELECT token_mac, org_id, id FROM codename.enrollments
WHERE id = '00000000-0000-4000-8000-0000000000a7';
INSERT INTO codename.enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,expires_at,phase)
VALUES ('00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-0000000000a7',
    '00000000-0000-4000-8000-0000000000b5','{edge}',sha256('enrollment-b'::bytea),1,now()+interval '10 minutes','Pending');
INSERT INTO codename.enrollment_token_index (token_mac,org_id,enrollment_id)
SELECT token_mac,org_id,id FROM codename.enrollments WHERE org_id='00000000-0000-4000-8000-00000000000b';
SELECT set_config('app.lookup_mac', token_mac::text, true)
FROM codename.enrollment_token_index WHERE enrollment_id = '00000000-0000-4000-8000-0000000000a7';
SET LOCAL ROLE codename_signer;
DO $enrollment$
DECLARE org text;
BEGIN
    IF EXISTS (SELECT FROM codename.enrollment_token_index) THEN
        RAISE EXCEPTION 'signer가 등록 ID 없이 토큰 색인을 읽음';
    END IF;
    PERFORM set_config('app.lookup_enrollment', '00000000-0000-4000-8000-0000000000b7', true);
    IF EXISTS (SELECT FROM codename.enrollment_token_index) THEN
        RAISE EXCEPTION 'signer가 다른 ID의 토큰 색인을 읽음';
    END IF;
    PERFORM set_config('app.lookup_enrollment', '00000000-0000-4000-8000-0000000000a7', true);
    IF EXISTS (SELECT FROM codename.enrollment_token_index) THEN
        RAISE EXCEPTION '조직이 없는 등록 ID 조회';
    END IF;
    FOR org IN SELECT unnest(ARRAY['00000000-0000-4000-8000-00000000000a',
                                   '00000000-0000-4000-8000-00000000000b'])
    LOOP
        PERFORM set_config('app.org_id', org, true);
        IF (SELECT array_agg(org_id::text) FROM codename.enrollment_token_index) IS DISTINCT FROM ARRAY[org] THEN
            RAISE EXCEPTION '조직과 등록 ID의 조회 행이 예상과 다름';
        END IF;
    END LOOP;
END
$enrollment$;
SELECT qa4.expect_denied('signer 등록 토큰 색인 갱신', 'UPDATE codename.enrollment_token_index SET enrollment_id=DEFAULT WHERE false');
ROLLBACK;

INSERT INTO codename.human_sessions
    (id, user_id, session_mac, credential_generation, trust_generation, authenticated_at, recent_mfa_at, last_seen_at, expires_at, revoked_at)
VALUES ('00000000-0000-4000-8000-0000000000f1', '00000000-0000-4000-8000-0000000000a1',
    decode(repeat('2a',32),'hex'), 1, 1, now(), now(), now(), now() + interval '3 minutes', now());
INSERT INTO codename.api_tokens
    (org_id, id, issued_by, kind, scope_names, credential_generation, trust_generation, expires_at, revoked_at)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000f2',
    '00000000-0000-4000-8000-0000000000a1', 'pat', ARRAY['inventory:read'], 1, 1, now() + interval '3 minutes', now());
INSERT INTO codename.secret_versions (org_id, secret_id, id, version_no, purpose)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000d1',
    '00000000-0000-4000-8000-0000000000f3', 2, 'webhook');
INSERT INTO codename.secret_payloads (org_id, version_id, key_id, ciphertext, purpose)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000f3',
    'hook-fixture', decode(repeat('aa',32),'hex'), 'webhook');

INSERT INTO codename.secret_versions (org_id, secret_id, id, version_no, purpose)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000d1',
    '00000000-0000-4000-8000-0000000000f4', 3, 'source-key');
INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,
    approved_branch,private_key_version_id,webhook_secret_version_id)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e2','qa4-source','10','11','12','main',
    '00000000-0000-4000-8000-0000000000f4','00000000-0000-4000-8000-0000000000f3');
INSERT INTO codename.source_hook_index VALUES
    ('00000000-0000-4000-8000-0000000000e1','00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000e2');
INSERT INTO codename.api_tokens
    (org_id,id,issued_by,kind,scope_names,credential_generation,trust_generation,expires_at)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000f5',
    '00000000-0000-4000-8000-0000000000a1','pat',ARRAY['operations:read'],1,1,now()+interval '3 minutes');
INSERT INTO codename.api_token_index VALUES
    (decode(repeat('77',32),'hex'),'00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000f5');
INSERT INTO codename.operations
    (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
     action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,'00000000-0000-4000-8000-0000000000fe',project_id,environment_id,id,plan_digest,
    actor_id,subject_kind,subject_id,action,'environment','managed',actor_id,1,1 FROM codename.change_plans;
INSERT INTO codename.operation_authorizations
    (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,principal_user_id,principal_session_id)
SELECT org_id,id,policy_generation,subject_id,actor_id,plan_digest,authority,actor_id,
    '00000000-0000-4000-8000-0000000000f1' FROM codename.operations;
INSERT INTO codename.change_plans
    (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,
     plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT '00000000-0000-4000-8000-00000000000b','00000000-0000-4000-8000-0000000000b9',
    '00000000-0000-4000-8000-0000000000b2','00000000-0000-4000-8000-0000000000b3','00000000-0000-4000-8000-0000000000b1',
    actor_kind,action,subject_kind,'00000000-0000-4000-8000-0000000000b8',input_digest,diff_digest,
    plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at
FROM codename.change_plans WHERE org_id='00000000-0000-4000-8000-00000000000a';
INSERT INTO codename.operations
    (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
     action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,'00000000-0000-4000-8000-0000000000fd',project_id,environment_id,id,plan_digest,
    actor_id,subject_kind,subject_id,action,'environment','managed',actor_id,1,1
FROM codename.change_plans WHERE org_id='00000000-0000-4000-8000-00000000000b';

BEGIN;
INSERT INTO codename.project_grants (org_id, project_id, user_id, access)
SELECT p.org_id, p.id, m.user_id, 'manage'
FROM codename.projects AS p JOIN codename.memberships AS m USING (org_id);
INSERT INTO codename.secret_versions (org_id, secret_id, id, version_no, purpose)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000d1',
    '00000000-0000-4000-8000-0000000000fa', 64, 'provider-cloudflare');
INSERT INTO codename.provider_accounts
    (org_id, id, name, provider_type, provider_account_id, credential_version_id, scope_verified_at, active)
VALUES ('00000000-0000-4000-8000-00000000000a', '00000000-0000-4000-8000-0000000000fb',
    'qa-recovery-provider', 'cloudflare', 'fixture', '00000000-0000-4000-8000-0000000000fa', now(), true);
SET LOCAL SESSION AUTHORIZATION recovery_login;
SET LOCAL ROLE codename_recovery;
SET LOCAL app.subject_id = '00000000-0000-4000-8000-0000000000a1';
SET LOCAL app.installation_id = '00000000-0000-4000-8000-000000000099';
SET LOCAL app.org_id = '00000000-0000-4000-8000-00000000000a';
DO $revoke$
DECLARE
    changed bigint;
BEGIN
    IF EXISTS (SELECT id FROM codename.users) THEN
        RAISE EXCEPTION '다른 설치에서 주체 조회 문맥으로 계정 범위를 우회함';
    END IF;
    PERFORM set_config('app.installation_id','00000000-0000-4000-8000-000000000001',true);
    PERFORM set_config('app.subject_id','',true);
    IF (SELECT count(id) FROM codename.users) <> 2
        OR (SELECT count(org_id) FROM codename.memberships) <> 1
        OR (SELECT count(project_id) FROM codename.project_grants) <> 1
    THEN RAISE EXCEPTION '복구 설치·조직 조회 범위 불일치'; END IF;

    UPDATE codename.users SET disabled_at = now()
        WHERE id = '00000000-0000-4000-8000-0000000000a1';
    UPDATE codename.memberships SET revoked_at = now();
    UPDATE codename.project_grants SET revoked_at = now();
    -- 이미 폐기한 행은 되돌리거나 시간 값을 덮어쓸 수 없다.
    UPDATE codename.users SET disabled_at = NULL
        WHERE id = '00000000-0000-4000-8000-0000000000a1';
    IF FOUND THEN RAISE EXCEPTION '이미 기록한 계정 폐기가 바뀜'; END IF;
    UPDATE codename.memberships SET revoked_at = now() + interval '1 hour';
    IF FOUND THEN RAISE EXCEPTION '이미 기록한 멤버십 폐기가 바뀜'; END IF;
    UPDATE codename.project_grants SET revoked_at = NULL;
    IF FOUND THEN RAISE EXCEPTION '이미 기록한 프로젝트 권한 폐기가 바뀜'; END IF;
    IF NOT EXISTS (SELECT id FROM codename.users WHERE disabled_at = now())
        OR NOT EXISTS (SELECT user_id FROM codename.memberships WHERE revoked_at = now())
        OR NOT EXISTS (SELECT project_id FROM codename.project_grants WHERE revoked_at = now())
    THEN RAISE EXCEPTION '복구 폐기 또는 기존 폐기 시각 보존 실패'; END IF;
    PERFORM set_config('app.org_id','00000000-0000-4000-8000-00000000000b',true);
    IF NOT EXISTS (SELECT user_id FROM codename.memberships WHERE revoked_at IS NULL)
        OR NOT EXISTS (SELECT project_id FROM codename.project_grants WHERE revoked_at IS NULL)
    THEN RAISE EXCEPTION '다른 조직의 폐기 상태가 바뀜'; END IF;
    PERFORM set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
    RAISE NOTICE 'QA16-001 설치·조직 범위의 세 폐기 열과 폐기 시각 보존';
    UPDATE codename.provider_accounts SET active = false
        WHERE id = '00000000-0000-4000-8000-0000000000fb' AND active;
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN RAISE EXCEPTION '복구 역할의 공급자 비활성화 기대 1행, 실측 %', changed; END IF;
    RAISE NOTICE '복구 역할의 공급자 비활성화: 1행';
END
$revoke$;
SELECT qa4.expect_denied('복구 역할의 공급자 활성화 거부',
    $$UPDATE codename.provider_accounts SET active = true
      WHERE id = '00000000-0000-4000-8000-0000000000fb'$$);
SELECT qa4.expect_denied('복구 비밀번호 해시 읽기', 'SELECT password_phc FROM codename.users');
SELECT qa4.expect_denied('복구 MFA 암호문 읽기', 'SELECT mfa_ciphertext FROM codename.users');
SELECT qa4.expect_denied('복구 폐기 열 외 읽기', 'SELECT role FROM codename.memberships');
SELECT qa4.expect_denied('복구 권한 열 읽기', 'SELECT access FROM codename.project_grants');
SELECT qa4.expect_denied('복구 INSERT ' || table_name,
    format('INSERT INTO codename.%I (%I) SELECT NULL WHERE false', table_name, key_name))
FROM (VALUES ('users','id'), ('memberships','user_id'), ('project_grants','project_id')) AS t(table_name,key_name);
SELECT qa4.expect_denied('복구 DELETE ' || table_name,
    format('DELETE FROM codename.%I WHERE false', table_name))
FROM (VALUES ('users'), ('memberships'), ('project_grants')) AS t(table_name);
ROLLBACK;

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id','00000000-0000-4000-8000-000000000001',true);
INSERT INTO codename.host_reservations(host,installation_id,reservation_kind,reservation_generation)
    VALUES ('admin-fixture.example.test','00000000-0000-4000-8000-000000000001','management',1);
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT qa4.expect_denied('H1 등록 승인', 'UPDATE codename.enrollments SET phase = DEFAULT WHERE false');
SELECT qa4.expect_denied('H2 노드 키', 'UPDATE codename.agents SET public_key_fingerprint = DEFAULT WHERE false');
SELECT qa4.expect_denied('H7 계획 추가', 'INSERT INTO codename.change_plans (id) SELECT NULL WHERE false');
SELECT qa4.expect_denied('H7 작업 추가', 'INSERT INTO codename.operations (id) SELECT NULL WHERE false');
SELECT qa4.expect_denied('H9 리비전 추가', 'INSERT INTO codename.revisions (id) SELECT NULL WHERE false');
SELECT qa4.expect_denied('H15 노드 신뢰 세대', 'UPDATE codename.agents SET trust_generation = DEFAULT WHERE false');
SELECT qa4.expect_denied('H16 앱 선언', 'UPDATE codename.applications SET spec = DEFAULT WHERE false');
SELECT qa4.expect_denied('H16 터널 자격', 'UPDATE codename.tunnels SET connector_version_id = DEFAULT WHERE false');
SELECT qa4.expect_denied('H16 백업 목적지', 'UPDATE codename.backup_destinations SET endpoint = DEFAULT WHERE false');
SELECT qa4.expect_denied('H16 아티팩트 입력', 'UPDATE codename.artifact_submissions SET digest = DEFAULT WHERE false');
SELECT qa4.expect_denied('H16 승인한 DNS 주소', 'UPDATE codename.routes SET approved_origin_addresses = DEFAULT WHERE false');
SELECT qa4.expect_denied('worker 공급자 발급 암호문 INSERT', 'INSERT INTO codename.secret_payloads (org_id) SELECT NULL WHERE false');
SELECT qa4.expect_denied('worker 가입 기록 INSERT', 'INSERT INTO codename.tailnet_join_material (org_id) SELECT NULL WHERE false');
SELECT qa4.expect_denied('배정된 단계 대상 변경', 'UPDATE codename.operation_steps SET agent_id = DEFAULT WHERE false');
SELECT qa4.expect_denied('독립 체크포인트', 'UPDATE codename.agent_progress_checkpoints SET counter = DEFAULT WHERE false');
DO $worker$
BEGIN
    IF (SELECT count(*) FROM codename.applications) <> 1
        OR (SELECT count(*) FROM codename.secret_payloads WHERE purpose = 'webhook') <> 1
    THEN RAISE EXCEPTION 'worker 조직 또는 webhook 키 격리'; END IF;
END
$worker$;
COMMIT;

\connect - signer_login
BEGIN;
SET LOCAL ROLE codename_signer;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.subject_id','00000000-0000-4000-8000-0000000000a1',true);
DO $signer$
BEGIN
    IF NOT EXISTS (SELECT FROM codename.agent_progress_checkpoints WHERE counter=7)
        OR NOT EXISTS (SELECT FROM codename.api_tokens WHERE revoked_at IS NOT NULL)
        OR NOT EXISTS (SELECT FROM codename.human_sessions WHERE revoked_at IS NOT NULL)
        OR NOT EXISTS (SELECT FROM codename.memberships WHERE role='admin')
        OR NOT EXISTS (SELECT FROM codename.users WHERE credential_generation=1)
        OR NOT EXISTS (SELECT FROM codename.change_plans WHERE typed_input='{}'::jsonb)
        OR NOT EXISTS (SELECT FROM codename.operation_authorizations WHERE principal_session_id IS NOT NULL)
        OR EXISTS (SELECT FROM codename.memberships WHERE user_id='00000000-0000-4000-8000-0000000000b1')
        OR EXISTS (SELECT FROM codename.users WHERE id='00000000-0000-4000-8000-0000000000b1')
    THEN RAISE EXCEPTION 'signer 독립 재검증 입력 또는 조직 경계'; END IF;
END
$signer$;
SELECT qa4.expect_denied('signer 시크릿 암호문', 'SELECT ciphertext FROM codename.secret_payloads');
SELECT qa4.expect_denied('signer 사람 승인 변경', 'UPDATE codename.approvals SET phase = DEFAULT WHERE false');
SELECT qa4.expect_denied('H14 signer 표시 전용 diff', 'SELECT sanitized_diff FROM codename.change_plans WHERE false');
INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key)
SELECT org_id,id,enrollment_generation,sha256(delivery_public_key),delivery_public_key FROM codename.agents;
SELECT qa4.expect_denied('D-069 현재 봉인 키 두 개 금지',
    $statement$INSERT INTO codename.agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key)
    SELECT org_id,id,enrollment_generation,sha256(decode(repeat('ff',32),'hex')),decode(repeat('ff',32),'hex')
    FROM codename.agents$statement$, '23505');
COMMIT;

\connect - gateway_login
BEGIN;
SET LOCAL ROLE codename_gateway;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
INSERT INTO codename.receipt_inbox (org_id, frame)
VALUES ('00000000-0000-4000-8000-00000000000a', '\x01');
SELECT qa4.expect_denied('gateway 수신함 읽기', 'SELECT frame FROM codename.receipt_inbox');
SELECT qa4.expect_denied('gateway 수신함 수정', 'UPDATE codename.receipt_inbox SET frame=DEFAULT WHERE false');
SELECT qa4.expect_denied('gateway 수신함 삭제', 'DELETE FROM codename.receipt_inbox WHERE false');
SELECT qa4.expect_denied('gateway 업무 표', 'SELECT id FROM codename.operations');
SELECT qa4.expect_denied('gateway 조직 경계',
    $statement$INSERT INTO codename.receipt_inbox (org_id, frame)
    VALUES ('00000000-0000-4000-8000-00000000000b', '\x01')$statement$);
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
DO $receipt$
DECLARE frames integer;
BEGIN
    UPDATE codename.receipt_inbox SET processed_at=now() WHERE processed_at IS NULL AND frame='\x01';
    GET DIAGNOSTICS frames = ROW_COUNT;
    IF frames <> 1 THEN RAISE EXCEPTION '수신함 처리 표시 실패'; END IF;
    UPDATE codename.receipt_inbox SET processed_at=now() WHERE frame='\x01';
    GET DIAGNOSTICS frames = ROW_COUNT;
    IF frames <> 0 THEN RAISE EXCEPTION '수신함 처리 표시 재기록'; END IF;
    DELETE FROM codename.receipt_inbox WHERE frame='\x01';
    GET DIAGNOSTICS frames = ROW_COUNT;
    IF frames <> 0 THEN RAISE EXCEPTION '최근 처리한 수신함 행 삭제'; END IF;
    RAISE NOTICE 'worker 수신함 읽기·처리 표시 성공';
END
$receipt$;
SELECT qa4.expect_denied('worker 수신함 원문 수정', 'UPDATE codename.receipt_inbox SET frame=DEFAULT WHERE false');
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id','',true);
DO $no_scope$
BEGIN
    IF EXISTS (SELECT FROM codename.applications) OR EXISTS (SELECT FROM codename.plan_index)
        OR EXISTS (SELECT FROM codename.installation_owners)
    THEN RAISE EXCEPTION '키 및 조직 미설정 실패 닫힘'; END IF;
END
$no_scope$;
SELECT set_config('app.installation_id','00000000-0000-4000-8000-000000000001',true);
SELECT set_config('app.lookup_id','00000000-0000-4000-8000-0000000000a9',true);
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
DO $api$
BEGIN
    IF (SELECT count(*) FROM codename.installation_owners) <> 1
        OR (SELECT count(*) FROM codename.plan_index) <> 1
        OR NOT EXISTS (SELECT FROM codename.environments WHERE protected)
        OR EXISTS (SELECT FROM codename.users)
    THEN RAISE EXCEPTION '설치 소유·계획 키 조회 또는 시크릿 경계'; END IF;
END
$api$;
SELECT set_config('app.subject_id','00000000-0000-4000-8000-0000000000a1',true);
DO $own_subject$
BEGIN
    IF (SELECT count(*) FROM codename.users) <> 1
    THEN RAISE EXCEPTION 'H10 API 주체 범위 사용자 조회'; END IF;
END
$own_subject$;
SELECT qa4.expect_denied('관리 호스트 충돌',
    $statement$INSERT INTO codename.host_reservations(host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
    VALUES ('admin-fixture.example.test','00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-00000000000a',
        '00000000-0000-4000-8000-0000000000a8','route',1)$statement$, '23505');
SELECT qa4.expect_denied('웹훅 수신함 API 읽기', 'SELECT raw_body FROM codename.webhook_deliveries');
SELECT qa4.expect_denied('시크릿 암호문 API 읽기', 'SELECT ciphertext FROM codename.secret_payloads');
SELECT qa4.expect_denied('H12 확인 소비 수정', 'UPDATE codename.confirmation_consumptions SET consumed_at = DEFAULT WHERE false');
SELECT qa4.expect_denied('H12 확인 소비 삭제', 'DELETE FROM codename.confirmation_consumptions WHERE false');
SELECT qa4.expect_denied('H12 MFA 소비 수정', 'UPDATE codename.mfa_consumptions SET consumed_at = DEFAULT WHERE false');
SELECT qa4.expect_denied('H12 MFA 소비 삭제', 'DELETE FROM codename.mfa_consumptions WHERE false');
SELECT set_config('app.lookup_id','00000000-0000-4000-8000-0000000000e1',true);
INSERT INTO codename.webhook_deliveries (org_id, source_id, delivery_id, event_type, raw_body, signature_header)
SELECT org_id, source_id, '00000000-0000-4000-8000-0000000000e9', 'push', '\x01', 'sha256=' || repeat('2',64)
FROM codename.source_hook_index;
COMMIT;

BEGIN;
SET LOCAL ROLE codename_api;
DO $auth$
DECLARE validated_org uuid;
BEGIN
    IF EXISTS (SELECT FROM codename.plan_index) OR EXISTS (SELECT FROM codename.operation_index) THEN
        RAISE EXCEPTION 'H8 전역 객체 색인 열거';
    END IF;
    IF EXISTS (SELECT FROM codename.operations) THEN RAISE EXCEPTION '자격 검증 전 업무 조회'; END IF;
    PERFORM set_config('app.lookup_mac',decode(repeat('88',32),'hex')::text,true);
    IF EXISTS (SELECT FROM codename.api_token_index) OR EXISTS (SELECT FROM codename.api_tokens) THEN
        RAISE EXCEPTION '위조 자격이 조회됨';
    END IF;
    PERFORM set_config('app.lookup_mac',decode(repeat('77',32),'hex')::text,true);
    SELECT t.org_id INTO STRICT validated_org FROM codename.api_token_index x
      JOIN codename.api_tokens t ON (t.org_id,t.id)=(x.org_id,x.token_id)
      WHERE x.token_mac=decode(repeat('77',32),'hex') AND t.revoked_at IS NULL AND t.expires_at > now();
    IF EXISTS (SELECT FROM codename.operations) THEN RAISE EXCEPTION '검증 뒤 조직 거래 전 업무 조회'; END IF;
    PERFORM set_config('app.org_id',validated_org::text,true);
    IF NOT EXISTS (SELECT FROM codename.operations WHERE id='00000000-0000-4000-8000-0000000000fe')
        OR EXISTS (SELECT FROM codename.operations WHERE id='00000000-0000-4000-8000-0000000000fd')
    THEN RAISE EXCEPTION '조직 힌트 없는 토큰 또는 교차 조직 객체 검증'; END IF;
    RAISE NOTICE 'QA7-002 유효 토큰으로 조직 힌트 없이 Operation 조회 성공';
END
$auth$;
RESET ROLE;
ROLLBACK;

BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT set_config('app.installation_id','00000000-0000-4000-8000-000000000001',true);
DO $membership$
DECLARE affected integer;
BEGIN
    UPDATE codename.memberships SET revoked_at=now()
        WHERE user_id='00000000-0000-4000-8000-0000000000a1' AND revoked_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN RAISE EXCEPTION '멤버십 폐기 표시 실패'; END IF;
    INSERT INTO codename.revocations (org_id,sequence,subject_type,subject_id,trust_generation,proof_digest)
    VALUES ('00000000-0000-4000-8000-00000000000a',99,'membership','00000000-0000-4000-8000-0000000000a1',
        1,sha256(convert_to('membership-fixture','UTF8')));
    IF NOT EXISTS (SELECT FROM codename.revocations WHERE sequence=99 AND subject_type='membership')
        THEN RAISE EXCEPTION '멤버십 폐기 기록 누락'; END IF;
    RAISE NOTICE '한 거래에서 멤버십 폐기 표시·단조 기록 성공';
END
$membership$;
SELECT qa4.expect_denied('멤버십 역할 수정', 'UPDATE codename.memberships SET role=DEFAULT WHERE false');
SELECT qa4.expect_denied('멤버십 삭제', 'DELETE FROM codename.memberships WHERE false');
ROLLBACK;

SET ROLE codename_api;
DO $cleared$
BEGIN
    IF EXISTS (SELECT FROM codename.applications) OR EXISTS (SELECT FROM codename.plan_index)
        OR EXISTS (SELECT FROM codename.installation_owners)
    THEN RAISE EXCEPTION '롤백 뒤 RLS 범위 누출'; END IF;
END
$cleared$;
RESET ROLE;

-- R4RV-007(D-019·D-059 보강): 레지스트리 수집 예약, 참조 보호, 수집 완료 제출 행 삭제.
-- 조직 A의 계정 c51에 수집할 digest(5a)와 살아 있는 digest(5b)를 둔다. 끝에서 모두 지운다.
\connect - postgres
BEGIN;
INSERT INTO codename.registry_accounts (org_id,id,name,origin,repository)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-000000000c51',
    'registry-gc','https://gc.example.test','fixture/gc');
INSERT INTO codename.artifact_submissions
    (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES
    ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2',
     '00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
     '00000000-0000-4000-8000-000000000c52','00000000-0000-4000-8000-000000000c51',
     decode(repeat('5a',32),'hex'),'{linux/amd64}'),
    ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2',
     '00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
     '00000000-0000-4000-8000-000000000c53','00000000-0000-4000-8000-000000000c51',
     decode(repeat('5b',32),'hex'),'{linux/amd64}');
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT codename.lock_registry_digest('00000000-0000-4000-8000-00000000000a',
    '00000000-0000-4000-8000-000000000c51',decode(repeat('5a',32),'hex'));
INSERT INTO codename.registry_collection_claims (org_id,registry_id,digest)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-000000000c51',
    decode(repeat('5a',32),'hex'));
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT qa4.expect_denied('R4RV-007 수집 중 digest의 제출',
    $statement$INSERT INTO codename.artifact_submissions
        (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
    VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2',
        '00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
        '00000000-0000-4000-8000-000000000c54','00000000-0000-4000-8000-000000000c51',
        decode(repeat('5a',32),'hex'),'{linux/amd64}')$statement$, '23514');
-- 연결 보호는 BEFORE INSERT 트리거라 리비전 FK 검사보다 먼저 거부한다.
SELECT qa4.expect_denied('R4RV-007 수집 중 digest의 리비전 연결',
    $statement$INSERT INTO codename.revision_artifacts
        (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
    VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2',
        '00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
        '00000000-0000-4000-8000-000000000c55','00000000-0000-4000-8000-000000000c52')$statement$, '23514');
SELECT qa4.expect_denied('R4RV-007 API의 수집 예약 추가',
    'INSERT INTO codename.registry_collection_claims (org_id) SELECT NULL WHERE false');
DO $api_collection$
BEGIN
    IF (SELECT count(*) FROM codename.registry_collection_claims WHERE deleted_at IS NULL) <> 1
    THEN RAISE EXCEPTION 'API가 수집 중 예약을 읽지 못함'; END IF;
    RAISE NOTICE 'R4RV-007 수집 중 예약은 제출과 리비전 연결을 23514로 막음';
END
$api_collection$;
ROLLBACK;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
SELECT qa4.expect_denied('R4RV-007 수집 중 digest의 보호 시각 갱신',
    $statement$UPDATE codename.artifact_submissions SET protected_until = now() + interval '1 hour'
    WHERE id = '00000000-0000-4000-8000-000000000c52'$statement$, '23514');
SELECT qa4.expect_denied('R4RV-007 수집 예약의 digest 변경',
    'UPDATE codename.registry_collection_claims SET digest = DEFAULT WHERE false');
DO $collection$
DECLARE affected integer;
BEGIN
    DELETE FROM codename.artifact_submissions WHERE id = '00000000-0000-4000-8000-000000000c53';
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 0 THEN RAISE EXCEPTION '예약 없는 제출 행 삭제 %행', affected; END IF;
    DELETE FROM codename.artifact_submissions WHERE id = '00000000-0000-4000-8000-000000000c52';
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 0 THEN RAISE EXCEPTION '삭제 확인 전 제출 행 삭제 %행', affected; END IF;
    RAISE NOTICE 'R4RV-007 살아 있는 제출 행 삭제: 0행';
    PERFORM codename.lock_registry_digest('00000000-0000-4000-8000-00000000000a',
        '00000000-0000-4000-8000-000000000c51',decode(repeat('5a',32),'hex'));
    UPDATE codename.registry_collection_claims SET deleted_at = clock_timestamp()
        WHERE registry_id = '00000000-0000-4000-8000-000000000c51' AND deleted_at IS NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN RAISE EXCEPTION '삭제 확인 기록 %행', affected; END IF;
    DELETE FROM codename.artifact_submissions
        WHERE registry_id = '00000000-0000-4000-8000-000000000c51' AND digest = decode(repeat('5a',32),'hex');
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN RAISE EXCEPTION '수집 완료 제출 행 삭제 %행', affected; END IF;
    RAISE NOTICE 'R4RV-007 수집 완료 제출 행 삭제: 1행';
END
$collection$;
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
INSERT INTO codename.artifact_submissions
    (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ('00000000-0000-4000-8000-00000000000a','00000000-0000-4000-8000-0000000000a2',
    '00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
    '00000000-0000-4000-8000-000000000c56','00000000-0000-4000-8000-000000000c51',
    decode(repeat('5a',32),'hex'),'{linux/amd64}');
DO $resubmit$
BEGIN
    IF NOT EXISTS (SELECT FROM codename.artifact_submissions WHERE id = '00000000-0000-4000-8000-000000000c56')
    THEN RAISE EXCEPTION '수집 완료 뒤 같은 앱의 재제출 실패'; END IF;
    RAISE NOTICE 'R4RV-007 수집 완료 뒤 같은 앱의 재제출 성공';
END
$resubmit$;
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id','00000000-0000-4000-8000-00000000000a',true);
DO $recollect$
DECLARE affected integer;
BEGIN
    PERFORM codename.lock_registry_digest('00000000-0000-4000-8000-00000000000a',
        '00000000-0000-4000-8000-000000000c51',decode(repeat('5a',32),'hex'));
    UPDATE codename.registry_collection_claims SET claimed_at = clock_timestamp(), deleted_at = NULL
        WHERE registry_id = '00000000-0000-4000-8000-000000000c51' AND deleted_at IS NOT NULL;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> 1 THEN RAISE EXCEPTION '같은 예약 행의 재수집 표시 %행', affected; END IF;
    RAISE NOTICE 'R4RV-007 같은 예약 행을 다시 수집 중으로 바꿈';
END
$recollect$;
SELECT qa4.expect_denied('R4RV-007 재수집 중 재제출 행의 보호 시각 갱신',
    $statement$UPDATE codename.artifact_submissions SET protected_until = now() + interval '1 hour'
    WHERE id = '00000000-0000-4000-8000-000000000c56'$statement$, '23514');
ROLLBACK;

\connect - postgres
BEGIN;
DELETE FROM codename.artifact_submissions WHERE registry_id = '00000000-0000-4000-8000-000000000c51';
DELETE FROM codename.registry_collection_claims WHERE registry_id = '00000000-0000-4000-8000-000000000c51';
DELETE FROM codename.registry_accounts WHERE id = '00000000-0000-4000-8000-000000000c51';
COMMIT;
