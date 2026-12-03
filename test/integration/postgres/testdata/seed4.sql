-- QA4-R3 시드 보강(슈퍼유저, seed3 뒤): R3에서 새로 시험할 행.
--  dc 배치 그룹 pg-b(터널 없는 그룹), dd 레지스트리·e8 아티팩트(작성자 adapt와 같은 값),
--  e3 관리형 DNS 라우트(dns.example.test)+예약+dns_records(zone-1/rec-1), route ce의 route_groups(c7),
--  e5 Tailscale 계정(e6 자격)·e7 tailnet-join 버전·e4 가입 기록(작업 fe), a6 노드 봉인 키는 작성자 db-boundaries가 이미 넣었다.
SET search_path = codename, pg_catalog;
\set A '''00000000-0000-4000-8000-00000000000a'''
\set I '''00000000-0000-4000-8000-000000000001'''
BEGIN;
INSERT INTO placement_groups (org_id,id,name,runtime) VALUES (:A,'00000000-0000-4000-8000-0000000000dc','pg-b','docker');
INSERT INTO registry_accounts (org_id,id,name,origin,repository)
  VALUES (:A,'00000000-0000-4000-8000-0000000000dd','registry-a','https://registry.example.test','fixture/app');
INSERT INTO artifact_submissions (org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
  VALUES (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8',
          '00000000-0000-4000-8000-0000000000e8','00000000-0000-4000-8000-0000000000dd',decode(repeat('bc',32),'hex'),'{linux/amd64}');
INSERT INTO provider_zones (org_id,account_id,zone_id,zone_name) VALUES (:A,'00000000-0000-4000-8000-0000000000d6','zone-1','example.test');
INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,exposure_mode,dns_mode,routing_mode,selected_group_id,account_id,approved_origin_addresses) VALUES
  (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000a8','00000000-0000-4000-8000-0000000000c3',
   '00000000-0000-4000-8000-0000000000e3','dns.example.test','http','edge','managed','single','00000000-0000-4000-8000-0000000000c7','00000000-0000-4000-8000-0000000000d6','{192.0.2.10}');
INSERT INTO host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation) VALUES
  ('dns.example.test',:I,:A,'00000000-0000-4000-8000-0000000000e3','route',1);
INSERT INTO dns_records (org_id,route_id,account_id,zone_id,remote_record_id,record_type,owner_mark,desired_value,phase) VALUES
  (:A,'00000000-0000-4000-8000-0000000000e3','00000000-0000-4000-8000-0000000000d6','zone-1','rec-1','A','codename:route','192.0.2.10','Verified');
INSERT INTO route_groups VALUES (:A,'00000000-0000-4000-8000-0000000000a2','00000000-0000-4000-8000-0000000000a3','00000000-0000-4000-8000-0000000000ce','00000000-0000-4000-8000-0000000000c7');
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose) VALUES
  (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000e6',8,'provider-tailscale'),
  (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000e7',9,'tailnet-join');
INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000e5','ts-a','tailscale','tailnet-1','00000000-0000-4000-8000-0000000000e6');
INSERT INTO tailnet_join_material (org_id,id,server_id,account_id,operation_id,token_version_id,expires_at) VALUES
  (:A,'00000000-0000-4000-8000-0000000000e4','00000000-0000-4000-8000-0000000000a4','00000000-0000-4000-8000-0000000000e5',
   '00000000-0000-4000-8000-0000000000fe','00000000-0000-4000-8000-0000000000e7',now()+interval '1 hour');
COMMIT;
SELECT 'seed4 routes='||count(*) FROM routes;
