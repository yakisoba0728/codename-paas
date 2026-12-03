-- 3차 수명주기 픽스처로 새 라우트·복구·보류 계약을 검증한다.
\set A '00000000-0000-4000-8000-00000000000a'
\set B '00000000-0000-4000-8000-00000000000b'
\set I '00000000-0000-4000-8000-000000000001'
\set O '00000000-0000-4000-8000-0000000000fe'

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT set_config('app.org_id', :'A', true);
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
SELECT qa4.expect_denied('EDGE-5 worker는 전환 마무리 불가', $$UPDATE routes SET exposure_mode='tunnel'$$);
SELECT qa4.expect_denied('TXT-9 worker는 대기 토큰 읽기 불가', 'SELECT token FROM route_dns_challenges');
SELECT qa4.expect_denied('DR-1 worker는 복구 단계 읽기 불가', 'SELECT stage FROM recovery_states');
SELECT qa4.expect_rows('HLD-1 승인 뒤 위험 상향 보류 기록',
    format($sql$UPDATE operations SET phase='Held',reason='risk-escalated',finished_at=NULL WHERE id=%L$sql$, :'O'), 1);
SELECT qa4.expect_denied('HLD-2 취소에는 위험 상향 사유를 기록할 수 없음',
    format($sql$UPDATE operations SET phase='Cancelled',finished_at=now() WHERE id=%L$sql$, :'O'), '23514');
SELECT qa4.expect_denied('HLD-3 보류에는 사유가 필요함',
    format($sql$UPDATE operations SET reason=NULL WHERE id=%L$sql$, :'O'), '23514');
ROLLBACK;

\connect - recovery_login
BEGIN;
SET LOCAL ROLE codename_recovery;
SELECT set_config('app.installation_id', :'I', true);
INSERT INTO recovery_states (installation_id,cause,stage,trust_generation,floor_generation)
    VALUES (:'I','restore','awaiting-checkpoint',1,1);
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
SELECT qa4.expect_denied('DR-2 복구 도구는 별도 SELECT 권한 없음', 'SELECT stage FROM recovery_states');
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
SELECT qa4.expect_rows('DR-5 복구 단계만 갱신',
    $$UPDATE recovery_states SET stage='awaiting-fence',updated_at=now()$$, 1);
COMMIT;

\connect - api_login
BEGIN;
SET LOCAL ROLE codename_api;
SELECT qa4.expect_rows('DR-6 설치 문맥 없는 복구 단계 조회', 'SELECT cause,stage,emergency FROM recovery_states', 0);
SELECT set_config('app.installation_id', :'A', true);
SELECT qa4.expect_rows('DR-7 다른 설치 문맥의 복구 단계 조회', 'SELECT stage FROM recovery_states', 0);
SELECT set_config('app.installation_id', :'I', true), set_config('app.org_id', :'A', true);
SELECT qa4.expect_rows('DR-8 새 연결에서 잠금·복구 단계 조회',
    $$SELECT cause,stage,emergency FROM recovery_states WHERE stage='awaiting-fence' AND cause='restore'$$, 1);
SELECT qa4.expect_denied('DR-9 API의 체크포인트 메타데이터 조회 거부', 'SELECT checkpoint_digest FROM recovery_states');
SELECT qa4.expect_denied('DR-10 API의 복구 상태 갱신 거부', $$UPDATE recovery_states SET stage='unlocked'$$);
SELECT qa4.expect_rows('EDGE-6 승인 Operation의 전환 마무리',
    $$UPDATE routes SET exposure_mode=pending_exposure_mode,tunnel_id=pending_tunnel_id,account_id=pending_account_id,
      pending_exposure_mode=NULL,pending_tunnel_id=NULL,pending_account_id=NULL,pending_change=NULL,pending_operation_id=NULL
      WHERE host='dns.example.test' AND pending_operation_id='00000000-0000-4000-8000-0000000000fe'$$, 1);
COMMIT;

\connect - signer_login
BEGIN;
SET LOCAL ROLE codename_signer;
SELECT set_config('app.installation_id', :'I', true);
SELECT qa4.expect_denied('DR-11 signer의 복구 단계 조회 거부', 'SELECT stage FROM recovery_states');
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
