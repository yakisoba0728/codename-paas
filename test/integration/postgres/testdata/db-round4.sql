-- 3차 수명주기 픽스처로 라우트·복구·보류·재시작 계약을 검증한다.
\set A '00000000-0000-4000-8000-00000000000a'
\set B '00000000-0000-4000-8000-00000000000b'
\set P '00000000-0000-4000-8000-0000000000a2'
\set E '00000000-0000-4000-8000-0000000000a3'
\set I '00000000-0000-4000-8000-000000000001'
\set O '00000000-0000-4000-8000-0000000000fe'
\set K '00000000-0000-4000-8000-0000000000ac'
\set U '00000000-0000-4000-8000-0000000000a1'
\set N '00000000-0000-4000-8000-0000000000a6'
\set CT '00000000-0000-4000-8000-0000000000f6'
\set APP '00000000-0000-4000-8000-0000000000a8'
\set T '00000000-0000-4000-8000-0000000000a5'
\set RP '00000000-0000-4000-8000-0000000000c8'
\set RR '00000000-0000-4000-8000-0000000000cc'
\set RE '00000000-0000-4000-8000-0000000000cd'

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
INSERT INTO clusters (org_id,id,name,distribution) VALUES (:'A',:'K','acl-cluster','k3s');
INSERT INTO cluster_bindings (org_id,project_id,environment_id,cluster_id,namespace,gateway_namespace,gateway_name)
    VALUES (:'A',:'P',:'E',:'K','acl-app','acl-gateway','edge');
INSERT INTO cluster_namespace_reservations (cluster_identity,namespace,org_id,cluster_id,environment_id)
    VALUES (sha256('acl-cluster'::bytea),'acl-app',:'A',:'K',:'E');
SELECT qa4.expect_rows('WR-1 API 네임스페이스 예약 조건부 갱신과 RETURNING',
    $$WITH changed AS (UPDATE cluster_namespace_reservations SET namespace='acl-app'
        WHERE namespace='acl-app' RETURNING cluster_identity,namespace)
      SELECT FROM changed WHERE namespace='acl-app' AND cluster_identity=sha256('acl-cluster'::bytea)$$, 1);
SELECT qa4.expect_rows('WR-2 API 네임스페이스 예약 충돌 분기의 조건부 갱신',
    format($sql$WITH changed AS (
        INSERT INTO cluster_namespace_reservations (cluster_identity,namespace,org_id,cluster_id,environment_id)
        VALUES (sha256('acl-cluster'::bytea),'acl-app',%L,%L,%L)
        ON CONFLICT (cluster_identity,namespace) DO UPDATE SET environment_id=excluded.environment_id
        WHERE cluster_namespace_reservations.org_id=excluded.org_id RETURNING namespace
      ) SELECT FROM changed WHERE namespace='acl-app'$sql$, :'A', :'K', :'E'), 1);
SELECT set_config('app.org_id', :'B', true);
SELECT qa4.expect_rows('WR-3 다른 조직의 네임스페이스 예약 조회 차단',
    $$SELECT FROM cluster_namespace_reservations WHERE namespace='acl-app'$$, 0);
SELECT qa4.expect_rows('WR-4 다른 조직의 네임스페이스 예약 갱신 차단',
    $$UPDATE cluster_namespace_reservations SET namespace='acl-app' WHERE namespace='acl-app' RETURNING namespace$$, 0);
ROLLBACK;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('RS-1 API가 기존 배치의 0에서 순번을 발급',
    format($sql$WITH issued AS (UPDATE placements SET issued_restart_ordinal=issued_restart_ordinal+1
        WHERE id=%L AND issued_restart_ordinal=0 RETURNING issued_restart_ordinal)
      SELECT FROM issued WHERE issued_restart_ordinal=1$sql$, :'RP'), 1);
SELECT qa4.expect_rows('RS-2 이전 기준을 가진 요청의 순번 발급은 0행',
    format('UPDATE placements SET issued_restart_ordinal=1 WHERE id=%L AND issued_restart_ordinal=0', :'RP'), 0);
SELECT qa4.expect_rows('RS-3 미적용 발급 순번을 재사용하지 않음',
    format($sql$WITH issued AS (UPDATE placements SET issued_restart_ordinal=issued_restart_ordinal+1
        WHERE id=%L AND issued_restart_ordinal=1 RETURNING issued_restart_ordinal)
      SELECT FROM issued WHERE issued_restart_ordinal=2$sql$, :'RP'), 1);
SELECT qa4.expect_denied('RS-9 API는 대상의 적용 순번을 기록하지 못함',
    $$UPDATE release_target_states SET applied_restart_ordinal=2 WHERE applied_restart_ordinal=0$$);
INSERT INTO route_dns_challenges (org_id,host,token,expires_at)
    VALUES (:'A','pending.example.test',repeat('A',26),now()+interval '168 hours');
SELECT qa4.expect_rows('TXT-1 대기 증명으로 호스트를 점유하지 않음',
    $$SELECT FROM host_reservations WHERE host='pending.example.test'$$, 0);
SELECT qa4.expect_rows('TXT-2 유효한 토큰 교체 거부',
    $$UPDATE route_dns_challenges SET token=repeat('B',26),issued_at=now(),expires_at=now()+interval '168 hours'$$, 0);
SELECT qa4.expect_rows('TXT-3 같은 조직·호스트의 유효 토큰 유지',
    $$SELECT FROM route_dns_challenges WHERE host='pending.example.test' AND token=repeat('A',26)$$, 1);
SELECT qa4.expect_denied('TXT-4 대문자 base32 형식 검증',
    format($sql$INSERT INTO route_dns_challenges (org_id,host,token,expires_at)
        VALUES (%L,'bad.example.test',repeat('a',26),now()+interval '168 hours')$sql$, :'A'), '23514');
SELECT qa4.expect_denied('TXT-5 검증 이름 전체 길이 제한',
    format($sql$INSERT INTO route_dns_challenges (org_id,host,token,expires_at)
        VALUES (%L,repeat(repeat('a',63)||'.',3)||repeat('b',50),repeat('A',26),now()+interval '168 hours')$sql$, :'A'), '23514');
SELECT set_config('app.org_id', :'B', true);
SELECT qa4.expect_rows('TXT-6 다른 조직의 대기 토큰 비가시',
    $$SELECT FROM route_dns_challenges WHERE host='pending.example.test'$$, 0);
INSERT INTO route_dns_challenges (org_id,host,token,expires_at)
    VALUES (:'B','pending.example.test',repeat('B',26),now()+interval '168 hours');
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('TXT-7 결속 거래의 토큰 1회 소비', $$DELETE FROM route_dns_challenges
    WHERE host='pending.example.test' AND token=repeat('A',26) AND expires_at>now()$$, 1);
SELECT qa4.expect_rows('TXT-8 다른 조직 토큰은 소비 불가',
    $$DELETE FROM route_dns_challenges WHERE host='pending.example.test'$$, 0);
UPDATE routes SET dns_mode='managed',account_id='00000000-0000-4000-8000-0000000000d6' WHERE host='dns.example.test';
SELECT qa4.expect_denied('EDGE-1 관리 DNS 계정을 함께 바꾸는 전환 거부',
    $$UPDATE routes SET pending_change='exposure-change',pending_operation_id='00000000-0000-4000-8000-0000000000fe',
      pending_exposure_mode='tunnel',pending_tunnel_id='00000000-0000-4000-8000-0000000000d5',
      pending_account_id='00000000-0000-4000-8000-0000000000e5' WHERE host='dns.example.test'$$, '23514');
SELECT qa4.expect_rows('EDGE-2 같은 계정의 새 경로 기록',
    $$UPDATE routes SET pending_change='exposure-change',pending_operation_id='00000000-0000-4000-8000-0000000000fe',
      pending_exposure_mode='tunnel',pending_tunnel_id='00000000-0000-4000-8000-0000000000d5',
      pending_account_id=account_id,route_generation=route_generation+1 WHERE host='dns.example.test'$$, 1);
SELECT qa4.expect_rows('EDGE-3 새 경로 준비 동안 원래 경로 유지',
    $$SELECT FROM routes WHERE host='dns.example.test' AND exposure_mode='edge' AND pending_exposure_mode='tunnel'$$, 1);
SELECT qa4.expect_rows('EDGE-4 전환 중 호스트 예약 유지',
    $$SELECT FROM host_reservations WHERE host='dns.example.test'$$, 1);
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('RS-4 worker의 배치 순번 발급 거부',
    format('UPDATE placements SET issued_restart_ordinal=3 WHERE id=%L', :'RP'));
INSERT INTO release_target_states (org_id,project_id,environment_id,application_id,release_id,placement_id,target_id,
    phase,observed_generation,observed_at) VALUES (:'A',:'P',:'E',:'APP',:'RE',:'RP',:'T','Pending',1,now());
SELECT qa4.expect_rows('RS-5 새 대상의 적용 순번은 0',
    format('SELECT FROM release_target_states WHERE release_id=%L AND applied_restart_ordinal=0', :'RE'), 1);
SELECT qa4.expect_denied('RS-6 리비전 없는 적용 순번은 0만 허용',
    format('UPDATE release_target_states SET applied_restart_ordinal=2 WHERE release_id=%L', :'RE'), '23514');
SELECT qa4.expect_rows('RS-7 worker의 리비전 결속 적용 순번 저장',
    format($sql$WITH applied AS (UPDATE release_target_states
        SET serving_revision_id=%L,applied_restart_ordinal=2,phase='Ready'
        WHERE release_id=%L AND placement_id=%L AND target_id=%L RETURNING applied_restart_ordinal)
      SELECT FROM applied WHERE applied_restart_ordinal=2$sql$, :'RR', :'RE', :'RP', :'T'), 1);
SELECT qa4.expect_denied('EDGE-5 worker는 전환 마무리 불가', $$UPDATE routes SET exposure_mode='tunnel'$$);
SELECT qa4.expect_denied('TXT-9 worker는 대기 토큰 읽기 불가', 'SELECT token FROM route_dns_challenges');
SELECT qa4.expect_denied('DR-1 worker의 복구 체크포인트 메타데이터 읽기 거부', 'SELECT checkpoint_digest FROM recovery_states');
SELECT qa4.expect_denied('DR-16 worker의 조건부 단계 전진 거부',
    $$UPDATE recovery_states SET stage='unlocked' WHERE stage='awaiting-fence' RETURNING stage$$);
SELECT qa4.expect_rows('HLD-1 승인 뒤 위험 상향 보류 기록',
    format($sql$UPDATE operations SET phase='Held',reason='risk-escalated',finished_at=NULL WHERE id=%L$sql$, :'O'), 1);
SELECT qa4.expect_denied('HLD-2 취소에는 위험 상향 사유를 기록할 수 없음',
    format($sql$UPDATE operations SET phase='Cancelled',finished_at=now() WHERE id=%L$sql$, :'O'), '23514');
SELECT qa4.expect_denied('HLD-3 보류에는 사유가 필요함',
    format($sql$UPDATE operations SET reason=NULL WHERE id=%L$sql$, :'O'), '23514');
ROLLBACK;

\connect - postgres
INSERT INTO codename.agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,
    certificate_chain_der,issued_at,expires_at)
    VALUES (:'A',:'N','\x00fa',1,1,'\x00',now(),now()+interval '1 day');
INSERT INTO codename.confirmation_tokens (org_id,id,project_id,environment_id,issued_by,token_mac,risk_level,
    max_changes,trust_generation,policy_generation,expires_at)
    VALUES (:'A',:'CT',:'P',:'E',:'U',sha256('acl-test'::bytea),'sensitive',1,1,1,now()+interval '1 hour');

INSERT INTO codename.human_sessions
    (id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at)
VALUES ('00000000-0000-4000-8000-0000000000f7',:'U',sha256('round4-active-session'::bytea),1,1,
    now(),now(),now(),now()+interval '1 hour');
SELECT revoked_at::text AS saved_session_revoked FROM codename.human_sessions
WHERE id='00000000-0000-4000-8000-0000000000f1' \gset

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true), set_config('app.org_id', :'A', true);
WITH fixtures(relation, field, predicate) AS (VALUES
    ('agent_certificates','revoked_at',format('agent_id=%L AND serial=%L AND revoked_at IS NULL', :'N','\x00fa')),
    ('agent_sealing_keys','revoked_at',format('agent_id=%L AND enrollment_generation=1 AND revoked_at IS NULL', :'N')),
    ('agents','revoked_at',format('id=%L AND revoked_at IS NULL', :'N')),
    ('api_tokens','revoked_at',$$id='00000000-0000-4000-8000-0000000000f5' AND revoked_at IS NULL$$),
    ('confirmation_tokens','revoked_at',format('id=%L AND revoked_at IS NULL', :'CT')),
    ('enrollments','revoked_at',$$id='00000000-0000-4000-8000-0000000000a7' AND revoked_at IS NULL$$),
    ('human_sessions','revoked_at',$$id='00000000-0000-4000-8000-0000000000f7' AND revoked_at IS NULL$$)
)
SELECT qa4.expect_denied('미폐기 NULL 거부 ' || relation,
    format('UPDATE %I SET revoked_at = revoked_at WHERE %s', relation, predicate))
FROM fixtures;
WITH fixtures(relation, field, predicate) AS (VALUES
    ('agent_certificates','revoked_at',format('agent_id=%L AND serial=%L AND revoked_at IS NULL', :'N','\x00fa')),
    ('agent_sealing_keys','revoked_at',format('agent_id=%L AND enrollment_generation=1 AND revoked_at IS NULL', :'N')),
    ('agents','revoked_at',format('id=%L AND revoked_at IS NULL', :'N')),
    ('api_tokens','revoked_at',$$id='00000000-0000-4000-8000-0000000000f5' AND revoked_at IS NULL$$),
    ('confirmation_tokens','revoked_at',format('id=%L AND revoked_at IS NULL', :'CT')),
    ('enrollments','revoked_at',$$id='00000000-0000-4000-8000-0000000000a7' AND revoked_at IS NULL$$),
    ('human_sessions','revoked_at',$$id='00000000-0000-4000-8000-0000000000f7' AND revoked_at IS NULL$$)
)
SELECT qa4.expect_rows('미폐기 실제 시각 기록 ' || relation,
    format('UPDATE %I SET revoked_at=now() WHERE %s RETURNING revoked_at', relation, predicate), 1)
FROM fixtures;
SELECT qa4.expect_rows('이미 폐기한 세션 갱신 차단',
    format('UPDATE human_sessions SET revoked_at=%s WHERE id=%L RETURNING revoked_at',
           value, '00000000-0000-4000-8000-0000000000f1'), 0)
FROM (VALUES ('NULL'), ('now()'), ('revoked_at')) AS choices(value);
SELECT qa4.expect_rows('기존 폐기 세션의 시각 보존',
    format('SELECT revoked_at FROM human_sessions WHERE id=%L AND revoked_at=%L',
           '00000000-0000-4000-8000-0000000000f1', :'saved_session_revoked'), 1);
SELECT qa4.expect_rows('조건부 갱신 ' || relation,
    format('UPDATE %I SET %I = %I WHERE %s RETURNING %I', relation, field, field, predicate, field), 1)
FROM (VALUES
    ('provider_accounts','active',$$id='00000000-0000-4000-8000-0000000000d6' AND NOT active$$),
    ('secret_refs','needs_review',$$id='00000000-0000-4000-8000-0000000000d1' AND NOT needs_review$$),
    ('tunnels','phase',$$id='00000000-0000-4000-8000-0000000000d5' AND phase='Pending'$$)
) AS fixtures(relation, field, predicate);

SELECT qa4.expect_rows('비상 해제 전 공급자 자격 폐기 거부',
    $$UPDATE secret_versions SET revoked_at=now() WHERE id='00000000-0000-4000-8000-0000000000d8'$$, 0);
INSERT INTO recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
VALUES (:'I','restore','checkpoint-unavailable',1,1);
SELECT qa4.expect_rows('공급자 계정이 가리키지 않는 자격 폐기 거부',
    $$UPDATE secret_versions SET revoked_at=now() WHERE id='00000000-0000-4000-8000-0000000000d9'$$, 0);
SELECT qa4.expect_denied('공급자 자격 미폐기 NULL 유지 거부',
    $$UPDATE secret_versions SET revoked_at=revoked_at WHERE id='00000000-0000-4000-8000-0000000000d8'$$);
SELECT qa4.expect_rows('공급자 자격 폐기 기록',
    $$UPDATE secret_versions SET revoked_at=now() WHERE id='00000000-0000-4000-8000-0000000000d8'$$, 1);
SELECT qa4.expect_rows('공급자 자격 폐기 덮어쓰기 차단',
    format('UPDATE secret_versions SET revoked_at=%s WHERE id=%L', value,'00000000-0000-4000-8000-0000000000d8'), 0)
FROM (VALUES ('NULL'), ('now()+interval ''1 hour'''), ('revoked_at')) AS choices(value);
SELECT qa4.expect_rows('공급자 자격 최초 폐기 시각 보존',
    $$SELECT revoked_at FROM secret_versions WHERE id='00000000-0000-4000-8000-0000000000d8' AND revoked_at=now()$$, 1);
SELECT qa4.expect_denied('WR-5 복구 도구의 확인 토큰 MAC 조회 거부', 'SELECT token_mac FROM confirmation_tokens');
SELECT qa4.expect_denied('WR-6 복구 도구의 세션 MAC 조회 거부', 'SELECT session_mac FROM human_sessions');
SELECT set_config('app.org_id', :'B', true);
SELECT qa4.expect_rows('WR-7 다른 조직의 폐기 갱신 차단',
    format($sql$UPDATE agents SET revoked_at=now() WHERE id=%L AND revoked_at IS NULL RETURNING revoked_at$sql$, :'N'), 0);
ROLLBACK;

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true);
INSERT INTO recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
    VALUES (:'I','restore','awaiting-checkpoint',1,1);
INSERT INTO recovery_checkpoint_destinations (installation_id,endpoint,bucket,org_id,verified_at,credential_generation)
    VALUES (:'I','https://checkpoint.example.test','checkpoint-fixture',:'A',now(),1);
UPDATE installations SET restore_locked=true;
INSERT INTO trust_keys (installation_id,key_id,purpose,trust_generation,public_key,not_before,expires_at)
    VALUES (:'I','checkpoint-fixture','recovery',1,decode(repeat('3a',32),'hex'),now(),now()+interval '1 day');
INSERT INTO recovery_checkpoint_entries (installation_id,sequence,trust_generation,event_kind,subject_ref,occurred_at,
    previous_digest,entry_digest,key_id,signature)
SELECT :'I',sequence,1,event,subject,now(),decode(repeat('00',32),'hex'),sha256(subject::bytea),
    'checkpoint-fixture',decode(repeat('3a',64),'hex')
FROM (VALUES
    (1,'session-revoked','user/'||:'A'||'/session/'||:'B'),
    (2,'certificate-revoked','org/'||:'A'||'/node/'||:'B'||'/cert/00fa'),
    (3,'role-removed','org/'||:'A'||'/project/'||:'B'||'/grant/'||:'I'),
    (4,'trust-advanced','installation/'||:'I')
) AS fixture(sequence,event,subject);
SELECT qa4.expect_rows('DR-2 복구 도구가 설치 행의 모든 복구 자료를 잠그고 읽음',
    $$SELECT * FROM recovery_states WHERE installation_id=local_installation() AND stage='awaiting-checkpoint' FOR UPDATE$$, 1);
SELECT qa4.expect_denied('DR-3 복구 단계 삭제 불가', 'DELETE FROM recovery_states');
SELECT qa4.expect_denied('DR-4 존재하지 않는 설치 범위에 상태 기록 불가',
    format($sql$INSERT INTO recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
        VALUES (%L,'restore','awaiting-checkpoint',1,1)$sql$, :'A'));
SELECT qa4.expect_denied('CP-1 사건·참조 종류 불일치',
    format($sql$INSERT INTO recovery_checkpoint_entries
      SELECT installation_id,10,trust_generation,event_kind,%L,occurred_at,previous_digest,entry_digest,key_id,signature
      FROM recovery_checkpoint_entries WHERE sequence=1$sql$, 'org/'||:'A'||'/token/'||:'B'), '23514');
SELECT qa4.expect_denied('CP-2 비정규 일련번호',
    $$INSERT INTO recovery_checkpoint_entries
      SELECT installation_id,10,trust_generation,event_kind,regexp_replace(subject_ref,'00fa$','0FA'),occurred_at,
       previous_digest,entry_digest,key_id,signature FROM recovery_checkpoint_entries WHERE sequence=2$$, '23514');
SELECT qa4.expect_denied('CP-3 참조한 설치와 증거의 설치 불일치',
    format($sql$INSERT INTO recovery_checkpoint_entries
      SELECT installation_id,10,trust_generation,event_kind,%L,occurred_at,previous_digest,entry_digest,key_id,signature
      FROM recovery_checkpoint_entries WHERE sequence=4$sql$, 'installation/'||:'A'), '23514');
SELECT qa4.expect_rows('DR-5 기대 단계 조건으로 전진하고 결과를 반환',
    $$WITH advanced AS (UPDATE recovery_states SET stage='awaiting-fence',updated_at=now()
        WHERE installation_id=local_installation() AND stage='awaiting-checkpoint' RETURNING stage,checkpoint_digest)
      SELECT FROM advanced WHERE stage='awaiting-fence' AND checkpoint_digest IS NULL$$, 1);
SELECT qa4.expect_rows('DR-17 지난 단계에서 재시도한 갱신은 효과 0',
    $$UPDATE recovery_states SET stage='awaiting-fence' WHERE stage='awaiting-checkpoint' RETURNING stage$$, 0);
SELECT qa4.expect_rows('DR-18 복구 행 재기록의 충돌 분기와 RETURNING',
    format($sql$WITH updated AS (
        INSERT INTO recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
        VALUES (%L,'restore','awaiting-fence',1,1)
        ON CONFLICT (installation_id) DO UPDATE SET updated_at=now()
        WHERE recovery_states.stage=excluded.stage RETURNING stage
      ) SELECT FROM updated WHERE stage='awaiting-fence'$sql$, :'I'), 1);
SELECT set_config('app.installation_id', '', true);
SELECT qa4.expect_rows('DR-19 문맥 없는 복구 도구의 조회 차단', 'SELECT * FROM recovery_states', 0);
SELECT set_config('app.installation_id', :'A', true);
SELECT qa4.expect_rows('DR-20 다른 설치 문맥의 복구 도구 조회 차단', 'SELECT * FROM recovery_states', 0);
SELECT qa4.expect_rows('DR-21 다른 설치 문맥의 조건부 전진은 효과 0',
    $$UPDATE recovery_states SET stage='unlocked' WHERE stage='awaiting-fence' RETURNING stage$$, 0);
COMMIT;

\connect - worker_login
BEGIN;
SET LOCAL ROLE codename_worker;
SELECT qa4.expect_rows('CP-4 설치 문맥 없는 worker 항목 조회 차단', 'SELECT * FROM recovery_checkpoint_entries', 0);
SELECT set_config('app.installation_id', :'A', true);
SELECT qa4.expect_rows('CP-5 다른 설치의 항목 조회 차단', 'SELECT * FROM recovery_checkpoint_entries', 0);
SELECT qa4.expect_rows('CP-6 다른 설치의 복제 위치 조회 차단', 'SELECT * FROM recovery_checkpoint_destinations', 0);
SELECT set_config('app.installation_id', :'I', true);
SELECT qa4.expect_rows('CP-7 worker가 설치 범위의 체크포인트 항목을 읽음',
    $$SELECT sequence,entry_digest,signature FROM recovery_checkpoint_entries WHERE sequence>2$$, 2);
SELECT qa4.expect_rows('CP-8 worker가 검증된 복제 위치를 읽음',
    $$SELECT endpoint,bucket FROM recovery_checkpoint_destinations WHERE verified_at IS NOT NULL AND credential_generation=1$$, 1);
SELECT qa4.expect_denied('CP-9 worker의 항목 추가 거부',
    'INSERT INTO recovery_checkpoint_entries SELECT * FROM recovery_checkpoint_entries WHERE false');
SELECT qa4.expect_denied('CP-10 worker의 기존 항목 수정 거부',
    'UPDATE recovery_checkpoint_entries SET signature=signature WHERE sequence=4');
SELECT qa4.expect_denied('CP-11 worker의 위치 검증 시각 쓰기 거부',
    'UPDATE recovery_checkpoint_destinations SET verified_at=now()');
ROLLBACK;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT qa4.expect_rows('DR-6 설치 문맥 없는 복구 단계 조회', 'SELECT cause,stage,emergency FROM recovery_states', 0);
SELECT set_config('app.installation_id', :'A', true);
SELECT qa4.expect_rows('DR-7 다른 설치 문맥의 복구 단계 조회', 'SELECT stage FROM recovery_states', 0);
SELECT qa4.expect_rows('CP-12 다른 설치의 DR 증거 조회 차단',
    'SELECT installation_id,verified_at FROM recovery_checkpoint_destinations', 0);
SELECT set_config('app.installation_id', :'I', true), set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('CP-13 API의 설치별 DR 증거 확인',
    'SELECT verified_at FROM recovery_checkpoint_destinations WHERE installation_id=local_installation() AND verified_at IS NOT NULL', 1);
SELECT qa4.expect_denied('CP-14 API의 endpoint 조회 거부', 'SELECT endpoint FROM recovery_checkpoint_destinations');
SELECT qa4.expect_denied('CP-15 API의 bucket 조회 거부', 'SELECT bucket FROM recovery_checkpoint_destinations');
SELECT qa4.expect_denied('CP API의 자격 세대 조회 거부', 'SELECT credential_generation FROM recovery_checkpoint_destinations');
SELECT qa4.expect_denied('CP-16 API의 항목 조회 거부', 'SELECT sequence FROM recovery_checkpoint_entries');
SELECT qa4.expect_rows('DR-8 새 연결에서 잠금·복구 단계 조회',
    $$SELECT cause,stage,emergency FROM recovery_states WHERE stage='awaiting-fence' AND cause='restore'$$, 1);
SELECT qa4.expect_denied('DR-9 API의 체크포인트 메타데이터 조회 거부', 'SELECT checkpoint_digest FROM recovery_states');
SELECT qa4.expect_denied('DR-10 API의 조건부 복구 단계 전진 거부',
    $$UPDATE recovery_states SET stage='unlocked' WHERE stage='awaiting-fence' RETURNING stage$$);
SELECT qa4.expect_rows('EDGE-6 승인 Operation의 전환 마무리',
    $$UPDATE routes SET exposure_mode=pending_exposure_mode,tunnel_id=pending_tunnel_id,account_id=pending_account_id,
      pending_exposure_mode=NULL,pending_tunnel_id=NULL,pending_account_id=NULL,pending_change=NULL,pending_operation_id=NULL
      WHERE host='dns.example.test' AND pending_operation_id='00000000-0000-4000-8000-0000000000fe'$$, 1);
COMMIT;

\connect - signer_login
BEGIN;
SET LOCAL ROLE codename_signer;
SELECT set_config('app.installation_id', :'I', true), set_config('app.org_id', :'A', true);
SELECT qa4.expect_denied('CP-17 signer의 위치 조회 거부', 'SELECT installation_id,verified_at FROM recovery_checkpoint_destinations');
SELECT qa4.expect_rows('CP-18 signer가 이전 체크포인트를 읽고 다음 항목을 추가함',
    $$WITH appended AS (
        INSERT INTO recovery_checkpoint_entries
        SELECT installation_id,sequence+1,trust_generation,event_kind,subject_ref,now(),entry_digest,
            sha256('next-checkpoint'::bytea),key_id,signature FROM recovery_checkpoint_entries WHERE sequence=4
        RETURNING sequence,previous_digest
      ) SELECT FROM appended WHERE sequence=5 AND previous_digest=(SELECT entry_digest FROM recovery_checkpoint_entries WHERE sequence=4)$$, 1);
SELECT qa4.expect_rows('RS-8 signer의 배치 발급 순번 조회',
    format('SELECT FROM placements WHERE id=%L AND issued_restart_ordinal=2', :'RP'), 1);
SELECT qa4.expect_denied('DR-11 signer의 복구 체크포인트 메타데이터 읽기 거부', 'SELECT checkpoint_digest FROM recovery_states');
SELECT qa4.expect_rows('DR-12 같은 설치의 이력 역행 잠금 기록',
    $$UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed'$$, 1);
SELECT qa4.expect_denied('DR-13 signer의 잠금 사유만 삭제 거부', 'UPDATE installations SET issuance_lock_reason=NULL');
COMMIT;

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true);
UPDATE installations SET restore_locked=false;
SELECT qa4.expect_rows('DR-14 단독 이력 역행 사유도 쓰기 보류',
    $$SELECT FROM installations WHERE NOT restore_locked AND NOT upgrade_failed_locked
      AND (restore_locked OR upgrade_failed_locked OR issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')$$, 1);
UPDATE recovery_states SET stage='unlocked',updated_at=now();
UPDATE installations SET issuance_locked=false,issuance_lock_reason=NULL;
SELECT qa4.expect_rows('DR-15 로컬 해제 뒤 쓰기 보류 해제',
    $$SELECT FROM installations WHERE NOT
      (restore_locked OR upgrade_failed_locked OR issuance_lock_reason IS NOT DISTINCT FROM 'cp-history-regressed')$$, 1);
COMMIT;
\connect - postgres

-- 역할별 단계·세대 판정 입력과 0행 조건을 시험한다. 제품 효과는 IR5-E-01에서 검증한다.
BEGIN;
UPDATE codename.recovery_states SET stage='awaiting-nodes',trust_generation=2;
SELECT set_config('app.installation_id', :'I', true);
SET LOCAL ROLE codename_api;
SELECT qa4.expect_rows('QA16-002 API 복구 작업 접수 단계·세대 일치',
    $$SELECT stage,trust_generation FROM codename.recovery_states WHERE stage='awaiting-nodes' AND trust_generation=2$$, 1);
SELECT qa4.expect_rows('QA16-002 공급자 작업은 노드 단계 밖',
    $$SELECT stage FROM codename.recovery_states WHERE stage='awaiting-providers' AND trust_generation=2$$, 0);
RESET ROLE;
SET LOCAL ROLE codename_worker;
SELECT qa4.expect_rows('QA16-002 worker의 단계 시작·호출 검증 열',
    $$SELECT installation_id,cause,stage,trust_generation FROM codename.recovery_states
        WHERE cause='restore' AND stage='awaiting-nodes' AND trust_generation=2$$, 1);
SELECT qa4.expect_rows('QA16-002 지난 세대의 단계 시작·호출 판정 거부',
    $$SELECT installation_id FROM codename.recovery_states WHERE stage='awaiting-nodes' AND trust_generation=1$$, 0);
SELECT set_config('app.installation_id', :'A', true);
SELECT qa4.expect_rows('QA16-002 다른 설치의 worker 단계 조회 차단',
    'SELECT installation_id,stage,trust_generation FROM codename.recovery_states', 0);
RESET ROLE;
SET LOCAL ROLE codename_signer;
SELECT qa4.expect_rows('QA16-002 다른 설치의 signer 단계 조회 차단',
    'SELECT installation_id,stage,trust_generation FROM codename.recovery_states', 0);
SELECT set_config('app.installation_id', :'I', true);
SELECT qa4.expect_rows('QA16-002 signer의 현재 단계·세대 서명 판정',
    $$SELECT installation_id,cause,stage,trust_generation FROM codename.recovery_states
        WHERE cause='restore' AND stage='awaiting-nodes' AND trust_generation=2$$, 1);
SELECT qa4.expect_rows('QA16-002 세대 불일치 서명 판정 거부',
    $$SELECT installation_id FROM codename.recovery_states WHERE stage='awaiting-nodes' AND trust_generation=1$$, 0);
ROLLBACK;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose,provider_ciphertext_digest)
    VALUES (:'A','00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-000000000061',
        81,'connector',sha256('connector-fixture'::bytea)),
        (:'A','00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-000000000062',
        82,'tailnet-join',sha256('tailnet-fixture'::bytea));
INSERT INTO secret_payloads (org_id,version_id,key_id,ciphertext,purpose)
    VALUES (:'A','00000000-0000-4000-8000-000000000061','bp4-fixture',decode(repeat('11',40),'hex'),'connector'),
           (:'A','00000000-0000-4000-8000-000000000062','bp4-fixture',decode(repeat('12',40),'hex'),'tailnet-join');
SELECT qa4.expect_rows('BP4-001 초기 DDL에서 공급자 접수 digest를 재조회',
    $$SELECT provider_ciphertext_digest FROM secret_versions
        WHERE provider_ciphertext_digest IS NOT NULL AND purpose IN ('connector','tailnet-join')$$, 2);
SELECT qa4.expect_denied('BP4-001 다른 용도의 공급자 digest 거부',
    $$UPDATE secret_versions SET purpose='runtime' WHERE provider_ciphertext_digest IS NOT NULL$$, '23514');
SELECT qa4.expect_denied('BP4-001 길이가 어긋난 digest 거부',
    $$UPDATE secret_versions SET provider_ciphertext_digest=decode('01','hex')
        WHERE provider_ciphertext_digest IS NOT NULL$$, '23514');
ROLLBACK;
\connect - postgres

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true);
INSERT INTO recovery_checkpoint_entries
SELECT installation_id,sequence+1,trust_generation,event_kind,subject_ref,occurred_at,
    entry_digest,sha256('restored-tail'::bytea),key_id,signature
FROM recovery_checkpoint_entries WHERE sequence=5;
SELECT qa4.expect_rows('BP4-003 설치 범위 로그 잇기',
    $$SELECT sequence FROM recovery_checkpoint_entries WHERE sequence=6
         AND previous_digest=(SELECT entry_digest FROM recovery_checkpoint_entries WHERE sequence=5)$$, 1);
SELECT qa4.expect_denied('BP4-003 기존 로그 수정 거부',
    'UPDATE recovery_checkpoint_entries SET signature=signature WHERE sequence=6');
SELECT qa4.expect_denied('BP4-003 기존 로그 삭제 거부',
    'DELETE FROM recovery_checkpoint_entries WHERE sequence=6');
ROLLBACK;
\connect - postgres

\connect - postgres
BEGIN;
INSERT INTO codename.enrollments (org_id,id,target_id,requested_roles,token_mac,trust_generation,expires_at,phase)
SELECT :'B', id, '00000000-0000-4000-8000-0000000000b5', requested_roles,
    sha256('round4-enrollment-b'::bytea),trust_generation,expires_at,phase
FROM codename.enrollments WHERE org_id=:'A' AND id='00000000-0000-4000-8000-0000000000a7';
INSERT INTO codename.enrollment_token_index (token_mac,org_id,enrollment_id)
SELECT token_mac,org_id,id FROM codename.enrollments WHERE id='00000000-0000-4000-8000-0000000000a7'
ON CONFLICT (org_id,enrollment_id) DO NOTHING;
SET LOCAL ROLE codename_signer;
SELECT set_config('app.lookup_enrollment','00000000-0000-4000-8000-0000000000a7',true);
SELECT qa4.expect_rows('등록 색인 조직 누락 0행','SELECT FROM codename.enrollment_token_index',0);
SELECT set_config('app.org_id',:'A',true);
SELECT qa4.expect_rows('등록 색인 조직 A 한 행','SELECT FROM codename.enrollment_token_index',1);
SELECT set_config('app.org_id',:'B',true);
SELECT qa4.expect_rows('등록 색인 조직 B 한 행','SELECT FROM codename.enrollment_token_index',1);
ROLLBACK;

BEGIN;
UPDATE codename.recovery_states SET stage='awaiting-providers', trust_generation=1 WHERE installation_id=:'I';
INSERT INTO codename.recovery_targets (installation_id,target_kind,org_id,target_id)
VALUES (:'I','provider',:'A','00000000-0000-4000-8000-0000000000d6');
UPDATE codename.change_plans SET action='recovery-provider-reissue',trust_generation=1,
  typed_input='{"providerMaterial":{"account":"00000000-0000-4000-8000-0000000000d6"}}'
WHERE org_id=:'A' AND id=(SELECT plan_id FROM codename.operations WHERE org_id=:'A' AND id=:'O');
UPDATE codename.operations SET action='recovery-provider-reissue',trust_generation=1 WHERE org_id=:'A' AND id=:'O';
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id',:'I',true),set_config('app.org_id',:'A',true);
SELECT qa4.expect_rows('복구 공급자 판정 작업 읽기','SELECT action FROM codename.operations',1);
SELECT qa4.expect_rows('복구 공급자 판정 계획 읽기','SELECT typed_input FROM codename.change_plans',1);
RESET ROLE;
UPDATE codename.change_plans SET typed_input='{"providerMaterial":{"account":"00000000-0000-4000-8000-0000000000e5"}}'
WHERE org_id=:'A' AND id=(SELECT plan_id FROM codename.operations WHERE org_id=:'A' AND id=:'O');
SET LOCAL ROLE codename_recovery;
SELECT qa4.expect_rows('복구 공급자 계획 대상 범위 밖','SELECT typed_input FROM codename.change_plans',0);
UPDATE codename.recovery_states SET trust_generation=2 WHERE installation_id=:'I';
SELECT qa4.expect_rows('복구 공급자 작업 세대 범위 밖','SELECT action FROM codename.operations',0);
UPDATE codename.recovery_states SET trust_generation=1,stage='awaiting-nodes' WHERE installation_id=:'I';
SELECT qa4.expect_rows('복구 공급자 작업 단계 범위 밖','SELECT action FROM codename.operations',0);
ROLLBACK;
