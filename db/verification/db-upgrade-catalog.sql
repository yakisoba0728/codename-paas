-- 객체 OID나 DROP COLUMN이 남긴 물리 슬롯 대신 이름과 논리 정의를 비교한다.
SET search_path = codename, pg_catalog;
WITH relations AS (
    SELECT oid,relname,relkind,relowner,relrowsecurity,relforcerowsecurity,reloptions,relacl
    FROM pg_class WHERE relnamespace='codename'::regnamespace
        AND relkind IN ('r','v','S','p')
),
snapshot AS (
    SELECT 'relation' AS kind,relname::text AS name,
        jsonb_build_array(relkind,relowner::regrole,relrowsecurity,relforcerowsecurity,reloptions) AS definition
    FROM relations
    UNION ALL
    SELECT 'column',r.relname || '.' || a.attname,
        jsonb_build_array(format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,
            pg_get_expr(d.adbin,d.adrelid))
    FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid
    LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
    WHERE a.attnum>0 AND NOT a.attisdropped AND r.relkind<>'S'
    UNION ALL
    SELECT 'constraint',coalesce(r.relname,t.typname) || '.' || c.conname,
        jsonb_build_array(pg_get_constraintdef(c.oid),c.convalidated)
    FROM pg_constraint c LEFT JOIN relations r ON r.oid=c.conrelid
    LEFT JOIN pg_type t ON t.oid=c.contypid
    WHERE c.connamespace='codename'::regnamespace
    UNION ALL
    SELECT 'type',t.typname,jsonb_build_array(t.typtype,format_type(t.typbasetype,t.typtypmod),t.typnotnull,
        (SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid=t.oid))
    FROM pg_type t WHERE t.typnamespace='codename'::regnamespace AND t.typtype IN ('e','d')
    UNION ALL
    SELECT 'policy',tablename || '.' || policyname,jsonb_build_array(permissive,
        (SELECT array_agg(role_name ORDER BY role_name) FROM unnest(roles) AS role_name),
        cmd,qual,with_check)
    FROM pg_policies WHERE schemaname='codename'
    UNION ALL
    SELECT 'function', p.oid::regprocedure::text, to_jsonb(pg_get_functiondef(p.oid))
    FROM pg_proc p WHERE p.pronamespace='codename'::regnamespace
    UNION ALL
    SELECT 'function-acl', p.oid::regprocedure::text,
        to_jsonb(ARRAY(SELECT entry::text FROM unnest(coalesce(p.proacl, acldefault('f', p.proowner))) AS entry
            ORDER BY entry::text COLLATE "C"))
    FROM pg_proc p WHERE p.pronamespace='codename'::regnamespace
    UNION ALL
    SELECT 'sequence-acl', relname,
        to_jsonb(ARRAY(SELECT entry::text FROM unnest(coalesce(relacl, acldefault('s', relowner))) AS entry
            ORDER BY entry::text COLLATE "C"))
    FROM relations WHERE relkind='S'
    UNION ALL
    SELECT 'index', c.relname, jsonb_build_array(pg_get_indexdef(c.oid), i.indisvalid)
    FROM pg_class c JOIN pg_index i ON i.indexrelid=c.oid
    WHERE c.relnamespace IN ('codename'::regnamespace, 'codename_queue'::regnamespace)
    UNION ALL
    SELECT 'statistics', s.stxname, to_jsonb(pg_get_statisticsobjdef(s.oid))
    FROM pg_statistic_ext s WHERE s.stxnamespace='codename'::regnamespace
)
SELECT kind,name,definition FROM snapshot ORDER BY kind COLLATE "C",name COLLATE "C",definition;
