-- 마이그레이션부터 복원 DB까지 읽기 전용 덤프 권한을 같은 조건으로 검사한다.
DO $backup_acl$
DECLARE
    backup oid := 'codename_backup'::regrole;
    schemas constant text[] := ARRAY['codename','codename_queue','codename_migrations'];
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE oid=backup AND rolbypassrls
        AND NOT (rolsuper OR rolcanlogin OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication))
        OR EXISTS (SELECT FROM pg_roles WHERE rolbypassrls AND rolname LIKE 'codename\_%' AND oid<>backup)
        OR EXISTS (SELECT FROM pg_auth_members WHERE member=backup)
        OR EXISTS (SELECT FROM pg_auth_members WHERE roleid=backup
            AND (member<>'backup_login'::regrole OR grantor=backup OR admin_option OR inherit_option OR NOT set_option))
        OR NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=backup AND member='backup_login'::regrole)
        OR EXISTS (SELECT FROM pg_roles WHERE rolname='backup_login'
            AND (rolbypassrls OR NOT rolcanlogin OR rolinherit OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication))
        OR EXISTS (SELECT FROM pg_auth_members WHERE member='backup_login'::regrole AND roleid<>backup)
        OR EXISTS (SELECT FROM pg_shdepend WHERE refclassid='pg_authid'::regclass AND refobjid=backup AND deptype='o')
    THEN RAISE EXCEPTION '덤프 역할의 속성·멤버십·소유 경계'; END IF;

    IF has_database_privilege(backup,current_database(),'CREATE,TEMPORARY')
        OR has_database_privilege('backup_login',current_database(),'CREATE,TEMPORARY')
        OR (SELECT count(*) FROM pg_namespace WHERE nspname=ANY(schemas)) <> 3
        OR EXISTS (SELECT FROM pg_namespace n
            WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND (
                has_schema_privilege(backup,n.oid,'USAGE') <> (n.nspname=ANY(schemas))
                OR has_schema_privilege(backup,n.oid,'CREATE,USAGE WITH GRANT OPTION')))
    THEN RAISE EXCEPTION '덤프 역할의 스키마/데이터베이스 권한'; END IF;

    IF EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE c.relkind IN ('r','p','v','m','f') AND n.nspname=ANY(schemas)
            AND (NOT has_table_privilege(backup,c.oid,'SELECT') OR has_table_privilege(backup,c.oid,
                'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION')))
        OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE c.relkind='S' AND n.nspname=ANY(schemas) AND
            (NOT has_sequence_privilege(backup,c.oid,'SELECT') OR has_sequence_privilege(backup,c.oid,
                'USAGE,UPDATE,SELECT WITH GRANT OPTION')))
        OR EXISTS (SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) p WHERE p.grantee=backup)
        OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            CROSS JOIN LATERAL aclexplode(c.relacl) p WHERE p.grantee=backup AND n.nspname<>ALL(schemas))
        OR EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
            WHERE n.nspname=ANY(schemas) AND has_function_privilege(backup,p.oid,'EXECUTE'))
    THEN RAISE EXCEPTION '덤프 역할의 표·시퀀스 SELECT 경계'; END IF;

    IF (SELECT count(*) FROM pg_default_acl d JOIN pg_namespace n ON n.oid=d.defaclnamespace
        CROSS JOIN LATERAL aclexplode(d.defaclacl) p WHERE d.defaclrole='codename_migrator'::regrole
        AND n.nspname=ANY(schemas) AND d.defaclobjtype IN ('r','S')
        AND p.grantee=backup AND p.privilege_type='SELECT' AND NOT p.is_grantable) <> 6
        OR EXISTS (SELECT FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
            CROSS JOIN LATERAL aclexplode(d.defaclacl) p WHERE p.grantee=backup AND NOT (
            d.defaclrole='codename_migrator'::regrole AND coalesce(n.nspname=ANY(schemas),false)
            AND d.defaclobjtype IN ('r','S') AND p.privilege_type='SELECT' AND NOT p.is_grantable))
    THEN RAISE EXCEPTION '덤프 역할의 마이그레이션 기본 권한'; END IF;
    RAISE NOTICE '덤프 전용 역할·세 스키마·기본 권한 검사 통과';
END
$backup_acl$;
