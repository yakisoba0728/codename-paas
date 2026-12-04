-- 정본의 카탈로그 대조에 포함되지 않은 뷰·트리거·큐 권한을 비교한다.
SET search_path = codename, pg_catalog;
WITH relations AS (
    SELECT c.*, n.nspname
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname IN ('codename','codename_queue') AND c.relkind IN ('r','p','v','m','S')
)
SELECT 'view', nspname || '.' || relname, to_jsonb(pg_get_viewdef(oid))
FROM relations WHERE relkind IN ('v','m')
UNION ALL
SELECT 'trigger', nspname || '.' || relname || '.' || tgname,
    jsonb_build_array(tgenabled, pg_get_triggerdef(t.oid))
FROM relations JOIN pg_trigger t ON tgrelid=relations.oid WHERE NOT tgisinternal
UNION ALL
SELECT 'relation-acl', nspname || '.' || relname, to_jsonb(ARRAY(
    SELECT acl::text FROM unnest(coalesce(relacl,
        acldefault(CASE WHEN relkind='S' THEN 's'::"char" ELSE 'r'::"char" END, relowner))) AS acl
    ORDER BY acl::text COLLATE "C"))
FROM relations
UNION ALL
SELECT 'column-acl', nspname || '.' || relname || '.' || attname, to_jsonb(ARRAY(
    SELECT acl::text FROM unnest(attacl) AS acl ORDER BY acl::text COLLATE "C"))
FROM relations JOIN pg_attribute ON attrelid=relations.oid WHERE NOT attisdropped AND attacl IS NOT NULL
UNION ALL
SELECT 'queue-relation', relname::text,
    jsonb_build_array(relkind, relowner::regrole, relrowsecurity, relforcerowsecurity, reloptions)
FROM relations WHERE nspname='codename_queue'
UNION ALL
SELECT 'sequence-options', nspname || '.' || relname,
    jsonb_build_array(format_type(seqtypid, NULL), seqstart, seqincrement, seqmax, seqmin, seqcache, seqcycle)
FROM relations JOIN pg_sequence ON seqrelid=relations.oid
UNION ALL
SELECT 'schema-acl', nspname::text, jsonb_build_array(nspowner::regrole, ARRAY(
    SELECT acl::text FROM unnest(coalesce(nspacl, acldefault('n', nspowner))) AS acl
    ORDER BY acl::text COLLATE "C"))
FROM pg_namespace WHERE nspname IN ('codename','codename_queue','codename_migrations')
UNION ALL
SELECT 'default-acl', nspname || '.' || defaclrole::regrole || '.' || defaclobjtype::text,
    to_jsonb(ARRAY(SELECT acl::text FROM unnest(defaclacl) AS acl ORDER BY acl::text COLLATE "C"))
FROM pg_default_acl JOIN pg_namespace ON pg_namespace.oid=defaclnamespace
WHERE nspname IN ('codename','codename_queue','codename_migrations')
UNION ALL
SELECT 'queue-policy', tablename || '.' || policyname,
    jsonb_build_array(permissive, roles, cmd, qual, with_check)
FROM pg_policies WHERE schemaname='codename_queue';
