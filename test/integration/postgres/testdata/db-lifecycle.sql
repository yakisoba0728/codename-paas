-- QA4-R3 seed2~4 및 db-boundaries.sql 적용 뒤 실제 로그인으로 판정한다.
CREATE FUNCTION qa4.expect_rows(label text, statement text, expected bigint)
RETURNS void LANGUAGE plpgsql AS $assert$
DECLARE affected bigint;
BEGIN
    EXECUTE statement;
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> expected THEN
        RAISE EXCEPTION '%: 행 수 % (기대 %)', label, affected, expected;
    END IF;
    RAISE NOTICE '%: 행 수 %', label, affected;
END
$assert$;

\set A '00000000-0000-4000-8000-00000000000a'
\set B '00000000-0000-4000-8000-00000000000b'
\set I '00000000-0000-4000-8000-000000000001'
\set P '00000000-0000-4000-8000-0000000000a9'
\set O '00000000-0000-4000-8000-0000000000fe'
\set SOURCE '00000000-0000-4000-8000-0000000000e2'

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('T-1 삭제 요청 전 터널 보존', 'DELETE FROM tunnels', 0);
SELECT qa4.expect_denied('T-2 다른 조직 작업의 삭제 결속',
    $$UPDATE tunnels SET delete_operation_id='00000000-0000-4000-8000-0000000000fd'$$, '23503');
SELECT qa4.expect_denied('T-3 API의 관측 단계 변경', $$UPDATE tunnels SET phase='Deleting'$$);
UPDATE routes SET exposure_mode='tunnel', tunnel_id='00000000-0000-4000-8000-0000000000db',
    account_id='00000000-0000-4000-8000-0000000000d6' WHERE host='app.example.test';
SELECT qa4.expect_rows('T-4 생성 세대의 삭제 의사 결속',
    format('UPDATE tunnels SET delete_operation_id=%L,generation=generation+1', :'O'), 1);
SELECT qa4.expect_rows('T-5 공급자 종료 전 터널 보존', 'DELETE FROM tunnels', 0);
SELECT qa4.expect_rows('R-1 관리 라우트의 삭제 요청 전 보존', $$DELETE FROM routes WHERE host='dns.example.test'$$, 0);
SELECT qa4.expect_rows('R-2 관리 DNS 전환 표시',
    format('UPDATE routes SET pending_operation_id=%L,pending_change=%L,route_generation=route_generation+1 WHERE host=%L',
           :'O', 'dns-change', 'dns.example.test'), 1);
SELECT qa4.expect_denied('R-3 기존 DNS 기록이 있으면 같은 계정의 수동 모드 전환도 거부',
    $$UPDATE routes SET dns_mode='manual',approved_origin_addresses='{}' WHERE host='dns.example.test'$$, '23503');
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('T-6 worker 터널 삭제 거부', 'DELETE FROM tunnels');
SELECT qa4.expect_denied('T-7 이전 세대 종료 관측 거부',
    $$UPDATE tunnels SET phase='Deleted',observed_generation=generation-1,connector_count=0$$, '23514');
SELECT qa4.expect_denied('T-8 연결이 남은 종료 관측 거부',
    $$UPDATE tunnels SET phase='Deleted',observed_generation=generation,connector_count=1$$, '23514');
SELECT qa4.expect_rows('T-9 같은 세대의 연결 없는 종료 관측',
    $$UPDATE tunnels SET phase='Deleted',observed_generation=generation,connector_count=0$$, 1);
SELECT qa4.expect_denied('R-4 worker 라우트 삭제 거부', 'DELETE FROM routes');
SELECT qa4.expect_denied('R-15 worker 라우트 그룹 삭제 거부', 'DELETE FROM route_groups');
SELECT qa4.expect_rows('R-5 전환 대기 DNS 정리',
    $$DELETE FROM dns_records WHERE remote_record_id='rec-1'$$, 1);
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('T-10 라우트가 참조하는 종료 터널 보존', 'DELETE FROM tunnels', '23503');
SELECT qa4.expect_rows('R-6 관리 DNS의 수동 전환 마무리',
    $$UPDATE routes SET dns_mode='manual',account_id=NULL,approved_origin_addresses='{}',
        pending_operation_id=NULL,pending_change=NULL WHERE host='dns.example.test'$$, 1);
SELECT qa4.expect_rows('R-7 수동 전환 뒤 호스트 예약 유지',
    $$SELECT FROM host_reservations WHERE host='dns.example.test'$$, 1);
UPDATE routes SET dns_mode='managed',account_id='00000000-0000-4000-8000-0000000000d6' WHERE host='dns.example.test';
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
INSERT INTO dns_records (org_id,route_id,account_id,zone_id,remote_record_id,record_type,owner_mark,desired_value)
    VALUES (:'A','00000000-0000-4000-8000-0000000000e3','00000000-0000-4000-8000-0000000000d6',
            'zone-1','rec-2','A','codename:route','192.0.2.10');
SELECT qa4.expect_rows('R-8 승인 표시 없는 DNS 정리 거부', $$DELETE FROM dns_records WHERE remote_record_id='rec-2'$$, 0);
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
UPDATE routes SET pending_operation_id=:'O',pending_change='delete',route_generation=route_generation+1
    WHERE host IN ('dns.example.test','app.example.test');
SELECT qa4.expect_denied('R-9 소유 DNS 정리 전 삭제 거부', $$DELETE FROM routes WHERE host='dns.example.test'$$, '23503');
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('R-10 소유 DNS 관측 정리', $$DELETE FROM dns_records WHERE remote_record_id='rec-2'$$, 1);
SELECT qa4.expect_denied('R-11 worker 네임스페이스 예약 삭제 거부', 'DELETE FROM cluster_namespace_reservations');
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('R-16 승인 작업의 라우트 그룹 마무리',
    format('DELETE FROM route_groups WHERE route_id IN (SELECT id FROM routes WHERE pending_operation_id=%L)', :'O'), 1);
SELECT qa4.expect_rows('R-12 관리·터널 라우트 마무리', format('DELETE FROM routes WHERE pending_operation_id=%L', :'O'), 2);
SELECT qa4.expect_rows('R-13 같은 거래의 호스트 예약 해제',
    $$DELETE FROM host_reservations WHERE host IN ('dns.example.test','app.example.test')$$, 2);
SELECT qa4.expect_rows('T-11 정리한 터널 마무리', format('DELETE FROM tunnels WHERE delete_operation_id=%L', :'O'), 1);
INSERT INTO tunnels (org_id,id,group_id,account_id,phase)
    VALUES (:'A','00000000-0000-4000-8000-0000000000d5','00000000-0000-4000-8000-0000000000c7',
            '00000000-0000-4000-8000-0000000000d6','Pending');
INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,
    exposure_mode,dns_mode,routing_mode,selected_group_id)
    VALUES (:'A','00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3',
        '00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000c3',
        '00000000-0000-4000-8000-0000000000d0','dns.example.test','http','edge','manual','single',
        '00000000-0000-4000-8000-0000000000c7');
INSERT INTO host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
    VALUES ('dns.example.test',:'I',:'A','00000000-0000-4000-8000-0000000000d0','route',1);
SET CONSTRAINTS ALL IMMEDIATE;
SELECT qa4.expect_rows('R-14 해제한 호스트 재예약', $$SELECT FROM host_reservations WHERE host='dns.example.test'$$, 1);
SELECT qa4.expect_rows('T-12 같은 그룹 터널 재생성', $$SELECT FROM tunnels WHERE phase='Pending'$$, 1);
COMMIT;

\connect - postgres
INSERT INTO codename.receipt_inbox (org_id,frame,received_at,processed_at) VALUES
    (:'A','\x1101',now()-interval '3 days',now()-interval '2 days'),
    (:'A','\x1102',now()-interval '3 days',now()-interval '1 hour'),
    (:'A','\x1103',now()-interval '3 days',NULL),
    (:'B','\x1104',now()-interval '3 days',now()-interval '2 days');

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('I-9 처리 시각 과거 설정 거부',
    $$UPDATE receipt_inbox SET processed_at=now()-interval '2 days' WHERE frame='\x1103'$$);
SELECT qa4.expect_rows('I-10 미처리·최근·타 조직은 보존', $$DELETE FROM receipt_inbox WHERE frame IN ('\x1102','\x1103','\x1104')$$, 0);
SELECT qa4.expect_rows('I-11 보존 만료 행만 삭제', $$DELETE FROM receipt_inbox WHERE frame='\x1101'$$, 1);
SELECT qa4.expect_denied('I-12 정규 서명 영수증은 런타임 삭제 거부', 'DELETE FROM work_receipts');
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('I-13 api 수신함 삭제 거부', 'DELETE FROM receipt_inbox');
SELECT set_config('app.stage_plan_id', :'P', true);
INSERT INTO staged_secret_values (org_id,plan_id,id,key_id,ciphertext,request_mac,expires_at)
    VALUES (:'A',:'P','00000000-0000-4000-8000-0000000000f6','fixture-key',decode(repeat('34',32),'hex'),
            decode(repeat('ab',32),'hex'),now()+interval '10 minutes');
COMMIT;

BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('S-1 계획 문맥 없는 임시 값은 숨김', 'SELECT ciphertext FROM staged_secret_values', 0);
SELECT set_config('app.stage_plan_id', :'P', true);
SAVEPOINT before_apply;
SELECT qa4.expect_rows('S-2 미만료 임시 입력 잠금',
    'SELECT ciphertext FROM staged_secret_values WHERE consumed_at IS NULL AND expires_at>now() FOR UPDATE', 1);
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose)
    VALUES (:'A','00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000f7',30,'runtime');
INSERT INTO secret_payloads (org_id,version_id,key_id,ciphertext,purpose)
    SELECT org_id,'00000000-0000-4000-8000-0000000000f7',key_id,ciphertext,'runtime' FROM staged_secret_values;
SELECT qa4.expect_rows('S-3 적용 전 단일 소비',
    'UPDATE staged_secret_values SET consumed_at=now(),key_id=NULL,ciphertext=NULL', 1);
ROLLBACK TO before_apply;
SELECT qa4.expect_rows('S-4 롤백 뒤 임시 입력 보존',
    'SELECT ciphertext FROM staged_secret_values WHERE consumed_at IS NULL AND ciphertext IS NOT NULL', 1);
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose)
    VALUES (:'A','00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000f7',30,'runtime');
INSERT INTO secret_payloads (org_id,version_id,key_id,ciphertext,purpose)
    SELECT org_id,'00000000-0000-4000-8000-0000000000f7',key_id,ciphertext,'runtime' FROM staged_secret_values;
SELECT qa4.expect_rows('S-5 적용 커밋에서 소비·암호문 제거',
    'UPDATE staged_secret_values SET consumed_at=now(),key_id=NULL,ciphertext=NULL', 1);
COMMIT;

BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true), set_config('app.stage_plan_id', :'P', true);
SELECT qa4.expect_rows('S-6 커밋 이후 중복 소비 0',
    'UPDATE staged_secret_values SET consumed_at=now(),key_id=NULL,ciphertext=NULL', 0);
SELECT qa4.expect_denied('L-1 API의 발급 잠금 쓰기 거부', 'UPDATE installations SET issuance_locked=true');
COMMIT;

\connect - postgres
UPDATE codename.staged_secret_values SET expires_at=now()-interval '1 minute' WHERE plan_id=:'P';
INSERT INTO codename.staged_secret_values (org_id,plan_id,id,key_id,ciphertext,request_mac,expires_at)
    VALUES (:'B','00000000-0000-4000-8000-0000000000b9','00000000-0000-4000-8000-0000000000f9','fixture-key',
            decode(repeat('34',32),'hex'),decode(repeat('cd',32),'hex'),now()-interval '1 minute');

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true), set_config('app.installation_id', :'I', true);
SELECT qa4.expect_denied('S-7 worker 소비 기록 쓰기 거부', 'UPDATE staged_secret_values SET consumed_at=now()');
SELECT qa4.expect_denied('S-8 worker 임시 암호문 읽기 거부', 'SELECT ciphertext FROM staged_secret_values');
SELECT qa4.expect_rows('S-9 지연 실행의 확정 버전 암호문',
    $$SELECT FROM secret_payloads WHERE version_id='00000000-0000-4000-8000-0000000000f7'
        AND ciphertext=decode(repeat('34',32),'hex')$$, 1);
SELECT qa4.expect_rows('S-10 소비 행·타 조직 미소비 행 정리 거부', 'DELETE FROM staged_secret_values', 0);
SELECT qa4.expect_denied('L-2 worker 발급 잠금 쓰기 거부', 'UPDATE installations SET issuance_locked=true');
COMMIT;
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'B', true);
SELECT qa4.expect_rows('S-11 조직의 만료된 미소비 행만 정리', 'DELETE FROM staged_secret_values', 1);
SELECT qa4.expect_rows('I-14 타 조직 행 보존 확인', $$SELECT FROM receipt_inbox WHERE frame='\x1104'$$, 1);
COMMIT;

\connect - signer_login
BEGIN;
SET LOCAL ROLE codename_signer;
SELECT set_config('app.org_id', :'A', true), set_config('app.installation_id', :'I', true);
SELECT qa4.expect_rows('L-3 signer 이력 역행 잠금 기록',
    $$UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed'$$, 1);
SELECT qa4.expect_denied('L-4 signer 잠금 해제 거부',
    'UPDATE installations SET issuance_locked=false,issuance_lock_reason=NULL');
SELECT qa4.expect_denied('I-15 signer 수신함 삭제 거부', 'DELETE FROM receipt_inbox');
SELECT qa4.expect_denied('G-1 signer의 TLS/라우트 관측 읽기 거부', 'SELECT tls_termination,observed_generation FROM routes');
SELECT qa4.expect_rows('G-2 signer의 터널 원격 ID 읽기는 조직에 한정',
    'SELECT remote_id FROM tunnels WHERE org_id <> codename.tenant_org()', 0);
SELECT qa4.expect_rows('G-3 signer의 터널 단계 읽기는 조직에 한정',
    'SELECT phase FROM tunnels WHERE org_id <> codename.tenant_org()', 0);
SELECT qa4.expect_rows('G-4 signer의 터널 관측 세대 읽기는 조직에 한정',
    'SELECT observed_generation FROM tunnels WHERE org_id <> codename.tenant_org()', 0);
SELECT qa4.expect_denied('G-5 signer의 할당 관측 읽기 거부', 'SELECT retired_at FROM assignments');
SELECT qa4.expect_rows('G-6 signer의 격리 관측 읽기는 조직에 한정',
    'SELECT isolation_degraded FROM servers WHERE org_id <> codename.tenant_org()', 0);
SELECT qa4.expect_denied('G-7 cluster 비등록 읽기 거부', 'SELECT id FROM clusters');
SELECT qa4.expect_rows('G-8 release 선언 읽기', 'SELECT revision_id FROM releases', 1);
SELECT qa4.expect_rows('G-9 환경 정책 읽기', 'SELECT protected,policy_generation FROM environments', 1);
COMMIT;

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true);
SELECT qa4.expect_rows('L-5 로컬 복구 거래만 잠금 해제',
    $$UPDATE installations SET issuance_locked=false,issuance_lock_reason=NULL,trust_generation=trust_generation+1
        WHERE issuance_lock_reason='cp-history-regressed'$$, 1);
SELECT qa4.expect_denied('I-16 recovery 수신함 삭제 거부', 'DELETE FROM receipt_inbox');
ROLLBACK;
\connect - postgres

INSERT INTO codename.webhook_deliveries (org_id,source_id,delivery_id,event_type,raw_body,signature_header,received_at,processed_at,verified)
    VALUES (:'A','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-000000000051',
        'push','\x42','sha256='||repeat('1',64),now()-interval '9 days',now()-interval '8 days',true);

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('W-1 API 웹훅 검증 기록 거부', 'UPDATE webhook_deliveries SET verified=true');
SELECT qa4.expect_denied('W-2 API 웹훅 정리 거부', 'DELETE FROM webhook_deliveries');
INSERT INTO trigger_observations (org_id,id,source_id,delivery_id,source_ref,transition_no,observed_sha,observed_at)
    VALUES (:'A','00000000-0000-4000-8000-000000000055',:'SOURCE',
        '00000000-0000-4000-8000-000000000051','refs/heads/main',1,repeat('a',40),now());
INSERT INTO trigger_observation_heads (org_id,source_id,source_ref,lookup_fence_no,lookup_expires_at)
    VALUES (:'A',:'SOURCE','refs/heads/main',1,'2026-12-03 00:00:30Z');
UPDATE trigger_observation_heads SET head_sha=repeat('a',40),transition_no=1,accepted_etag='"a"',
    lookup_expires_at=NULL WHERE lookup_fence_no=1 AND lookup_expires_at>'2026-12-03 00:00:02Z';
INSERT INTO webhook_deliveries (org_id,source_id,delivery_id,event_type,raw_body,signature_header)
    VALUES
        (:'A','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-000000000052','push','\x43','sha256='||repeat('1',64)),
        (:'A','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-000000000052','push','\x43','sha256='||repeat('2',64)),
        (:'A','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-000000000052','push','\x44','sha256='||repeat('2',64)),
        (:'A','00000000-0000-4000-8000-0000000000e2','00000000-0000-4000-8000-000000000053','push','\x43','sha256='||repeat('2',64));
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('W-3 검증 전 동일 본문이 검증 결과를 막지 않음',
    $$UPDATE webhook_deliveries SET processed_at=now(),verified=true WHERE delivery_id='00000000-0000-4000-8000-000000000052'
        AND raw_body='\x43' AND signature_header='sha256='||repeat('2',64)$$, 1);
SELECT qa4.expect_denied('W-4 검증한 전달 ID에 다른 본문 거부',
    $$UPDATE webhook_deliveries SET processed_at=now(),verified=true WHERE raw_body='\x44'$$, '23505');
SELECT qa4.expect_denied('W-5 다른 전달 ID와 같은 검증 본문 중복 거부',
    $$UPDATE webhook_deliveries SET processed_at=now(),verified=true WHERE delivery_id='00000000-0000-4000-8000-000000000053'$$, '23505');
SELECT qa4.expect_rows('W-6 오래된 처리 웹훅만 정리', 'DELETE FROM webhook_deliveries', 1);
SELECT qa4.expect_rows('W-7 검증 기록은 한 번만 기록',
    $$UPDATE webhook_deliveries SET processed_at=now(),verified=false WHERE processed_at IS NOT NULL$$, 0);
SELECT qa4.expect_denied('TRG-1 signer의 head INSERT 거부',
    $$INSERT INTO trigger_observation_heads (org_id) SELECT NULL WHERE false$$);
SELECT qa4.expect_denied('TRG-2 worker의 head UPDATE 거부',
    $$UPDATE trigger_observation_heads SET lookup_fence_no=lookup_fence_no+1$$);
SELECT qa4.expect_denied('TRG-3 worker의 head DELETE 거부', $$DELETE FROM trigger_observation_heads$$);
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('W-8 원문 삭제 뒤 승인 참조·SHA 보존',
    $$SELECT id FROM trigger_observations WHERE source_ref='refs/heads/main' AND observed_sha=repeat('a',40)$$, 1);
SELECT qa4.expect_rows('TRG-4 API가 소스·참조 head를 잠글 수 있음',
    $$SELECT FROM trigger_observation_heads WHERE source_ref='refs/heads/main' AND transition_no=1 FOR UPDATE$$, 1);
SELECT qa4.expect_denied('W-9 같은 소스·참조·전이 번호의 중복 접수 거부',
    format($sql$INSERT INTO trigger_observations (org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
        VALUES (%L,gen_random_uuid(),%L,'refs/heads/main',1,repeat('b',40),now())$sql$, :'A', :'SOURCE'), '23505');
SELECT qa4.expect_denied('TRG-5 전이 번호 0 거부',
    format($sql$INSERT INTO trigger_observations (org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
        VALUES (%L,gen_random_uuid(),%L,'refs/heads/main',0,repeat('a',40),now())$sql$, :'A', :'SOURCE'), '23514');
SELECT qa4.expect_denied('TRG-6 존재하지 않는 관측 전이로 head 결속 거부',
    $$UPDATE trigger_observation_heads SET transition_no=2 WHERE transition_no=1$$, '23503');
-- 고정한 DB 시각으로 공급자 조회와 응답 도착 순서를 독립적으로 재현한다.
UPDATE trigger_observation_heads SET lookup_fence_no=2,lookup_expires_at='2026-12-03 00:01:00Z'
    WHERE lookup_expires_at IS NULL;
SELECT qa4.expect_rows('TRG 펜스 점유 중 두 번째 조회 금지',
    $$UPDATE trigger_observation_heads SET lookup_fence_no=lookup_fence_no+1
      WHERE lookup_expires_at IS NULL OR lookup_expires_at<='2026-12-03 00:00:40Z'$$, 0);
UPDATE trigger_observation_heads SET lookup_pending=true WHERE lookup_fence_no=2;
UPDATE trigger_observation_heads SET lookup_pending=true WHERE lookup_fence_no=2;
SELECT qa4.expect_rows('TRG 만료된 현재 번호도 수락하지 않음',
    $$UPDATE trigger_observation_heads SET accepted_etag='"discarded"'
      WHERE lookup_fence_no=2 AND lookup_expires_at>'2026-12-03 00:01:00Z'$$, 0);
SELECT qa4.expect_rows('TRG 만료 인수와 대기 신호 하나 소비',
    $$UPDATE trigger_observation_heads SET lookup_fence_no=lookup_fence_no+1,lookup_pending=false,
        lookup_expires_at='2026-12-03 00:01:31Z'
      WHERE lookup_pending AND lookup_expires_at<='2026-12-03 00:01:01Z'
        AND accepted_etag='"a"' AND transition_no=1 RETURNING lookup_fence_no$$, 1);
INSERT INTO trigger_observations (org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
    VALUES (:'A',gen_random_uuid(),:'SOURCE','refs/heads/main',2,repeat('b',40),now());
SELECT qa4.expect_rows('TRG-7 현재 펜스의 다른 SHA와 ETag를 전이 2로 접수',
    $$UPDATE trigger_observation_heads SET head_sha=repeat('b',40),transition_no=2,accepted_etag='"b"',
        lookup_expires_at=NULL
      WHERE lookup_fence_no=3 AND lookup_expires_at>'2026-12-03 00:01:02Z' RETURNING transition_no$$, 1);
SELECT qa4.expect_rows('TRG-9 늦게 도착한 옛 펜스가 head·ETag를 덮지 못함',
    $$UPDATE trigger_observation_heads SET head_sha=repeat('a',40),accepted_etag='"discarded"'
      WHERE lookup_fence_no=2 AND lookup_expires_at>'2026-12-03 00:01:03Z' RETURNING transition_no$$, 0);
SELECT qa4.expect_rows('TRG 가짜 전이 없이 최종 head B',
    $$SELECT FROM trigger_observation_heads WHERE head_sha=repeat('b',40) AND accepted_etag='"b"'
        AND transition_no=2 AND NOT lookup_pending
        AND (SELECT count(*) FROM trigger_observations)=2$$, 1);
UPDATE trigger_observation_heads SET lookup_fence_no=4,lookup_expires_at='2026-12-03 00:01:34Z'
    WHERE lookup_expires_at IS NULL;
SELECT qa4.expect_rows('TRG-8 같은 SHA는 전이 없이 접수 ETag만 갱신',
    $$UPDATE trigger_observation_heads SET accepted_etag='"b-new"',lookup_expires_at=NULL
      WHERE lookup_fence_no=4 AND lookup_expires_at>'2026-12-03 00:01:05Z'
        AND head_sha=repeat('b',40) AND transition_no=2 RETURNING transition_no$$, 1);
UPDATE trigger_observation_heads SET lookup_fence_no=5,lookup_expires_at='2026-12-03 00:01:36Z'
    WHERE lookup_expires_at IS NULL;
INSERT INTO trigger_observations (org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
    VALUES (:'A',gen_random_uuid(),:'SOURCE','refs/heads/main',3,repeat('a',40),now());
SELECT qa4.expect_rows('TRG-10 첫 SHA로 돌아와도 새 전이 3을 기록',
    $$UPDATE trigger_observation_heads SET head_sha=repeat('a',40),transition_no=3,accepted_etag='"a"',
        lookup_expires_at=NULL
      WHERE lookup_fence_no=5 AND lookup_expires_at>'2026-12-03 00:01:07Z' RETURNING transition_no$$, 1);
SELECT qa4.expect_rows('TRG-11 A→B→A의 세 번 관측을 보존',
    $$SELECT FROM (SELECT array_agg(left(observed_sha,1) ORDER BY transition_no) AS heads
        FROM trigger_observations WHERE source_ref='refs/heads/main') AS trace WHERE heads=ARRAY['a','b','a']$$, 1);
INSERT INTO change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
    input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,
    trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT prior.org_id,obs.id,prior.project_id,prior.environment_id,obs.source_id,'trigger','planAppDeploy',prior.subject_kind,prior.subject_id,
    prior.input_digest,prior.diff_digest,sha256(uuid_send(obs.id)),prior.typed_input,prior.sanitized_diff,prior.base_generation,
    prior.base_policy_generation,prior.trust_generation,prior.risk_level,prior.impact,prior.change_count,prior.phase,now()+interval '1 hour'
FROM operations AS seed JOIN change_plans AS prior ON prior.org_id=seed.org_id AND prior.id=seed.plan_id
JOIN trigger_observations AS obs ON obs.org_id=prior.org_id WHERE seed.id=:'O' AND obs.source_id=:'SOURCE';
INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
    action,scope_kind,authority,authority_ref,trigger_ref,trust_generation,policy_generation)
SELECT plan.org_id,gen_random_uuid(),plan.project_id,plan.environment_id,plan.id,plan.plan_digest,plan.actor_id,plan.subject_kind,
    plan.subject_id,plan.action,'environment','github-trigger',obs.id,obs.id,plan.trust_generation,plan.base_policy_generation
FROM trigger_observations AS obs JOIN change_plans AS plan ON plan.org_id=obs.org_id AND plan.id=obs.id
WHERE obs.source_id=:'SOURCE';
SELECT qa4.expect_rows('TRG-12 같은 대상에 전이마다 Operation 하나',
    $$SELECT FROM operations AS op JOIN trigger_observations AS obs ON obs.org_id=op.org_id AND obs.id=op.trigger_ref
        WHERE op.authority='github-trigger' AND obs.source_ref='refs/heads/main'$$, 3);
SELECT set_config('app.org_id', :'B', true);
SELECT qa4.expect_rows('TRG-13 다른 조직의 head 조회 차단', $$SELECT FROM trigger_observation_heads$$, 0);
SELECT qa4.expect_rows('TRG-14 다른 조직의 head 갱신 차단',
    $$UPDATE trigger_observation_heads SET lookup_fence_no=lookup_fence_no+1 RETURNING transition_no$$, 0);
SELECT qa4.expect_denied('TRG-15 다른 조직으로 head 삽입 거부',
    format($sql$INSERT INTO trigger_observation_heads (org_id,source_id,source_ref,lookup_fence_no,lookup_expires_at)
        VALUES (%L,%L,'refs/heads/main',1,now())$sql$, :'A', :'SOURCE'));
COMMIT;
\connect - postgres
