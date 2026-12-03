-- QA4-R3: R2 seed3.sql 그대로(Cloudflare 계정·커넥터 시크릿 2개·터널(그룹 pg-a)·작업 ID 색인)
SET search_path = codename, pg_catalog;
\set A '''00000000-0000-4000-8000-00000000000a'''
INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose) VALUES
  (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000d8',5,'provider-cloudflare'),
  (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000d9',6,'connector'),
  (:A,'00000000-0000-4000-8000-0000000000d1','00000000-0000-4000-8000-0000000000da',7,'connector');
INSERT INTO provider_accounts (org_id,id,name,provider_type,provider_account_id,credential_version_id) VALUES
  (:A,'00000000-0000-4000-8000-0000000000d6','cf-a','cloudflare','acct-1','00000000-0000-4000-8000-0000000000d8');
INSERT INTO tunnels (org_id,id,group_id,account_id,connector_version_id,phase) VALUES
  (:A,'00000000-0000-4000-8000-0000000000db','00000000-0000-4000-8000-0000000000c7','00000000-0000-4000-8000-0000000000d6','00000000-0000-4000-8000-0000000000d9','Connected');
INSERT INTO operation_index VALUES ('00000000-0000-4000-8000-0000000000fe',:A), ('00000000-0000-4000-8000-0000000000fd','00000000-0000-4000-8000-00000000000b');
