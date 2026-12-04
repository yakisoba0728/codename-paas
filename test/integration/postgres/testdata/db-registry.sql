-- DDL 열 권한 회귀용 투영. 등록표의 관계 이름은 check-db-registry.py가 대조한다.
WITH relations AS (
    SELECT c.oid, c.relname, c.relacl,
        CASE
            WHEN c.relname IN ('host_reservations','cluster_namespace_reservations') THEN '1'
            WHEN c.relname = 'dispatch_organizations' THEN '2'
            WHEN c.relname IN ('installations','installation_owners','trust_keys','trust_checkpoints',
                'revocations','recovery_checkpoint_entries','recovery_checkpoint_destinations',
                'recovery_states','recovery_targets','authentication_summary_runs','provider_account_revocations','user_account_deletions',
                'checkpoint_revocation_sources','checkpoint_signer_progress','storage_key_history') THEN '3'
            WHEN c.relname IN ('audit_events','installation_audit') THEN '4'
            WHEN c.relname IN ('users','human_sessions','mfa_challenges','recovery_codes','step_up_challenges',
                'mfa_consumptions','bootstrap_tokens','api_token_index','enrollment_token_index',
                'source_hook_index','operation_index','plan_index','api_tokens','confirmation_tokens') THEN '5'
            ELSE '조직'
        END AS access_path
    FROM pg_class c
    WHERE c.relnamespace = 'codename'::regnamespace AND c.relkind IN ('r','v')
),
explicit_acl AS (
    SELECT relation.oid, a.grantee, a.privilege_type, '*' AS field
    FROM relations relation CROSS JOIN LATERAL aclexplode(relation.relacl) a
    UNION ALL
    SELECT relation.oid, a.grantee, a.privilege_type, col.attname AS field
    FROM relations relation JOIN pg_attribute col ON col.attrelid = relation.oid
        AND col.attnum > 0 AND NOT col.attisdropped
    CROSS JOIN LATERAL aclexplode(col.attacl) a
),
privilege_fields AS (
    SELECT a.oid, coalesce(r.rolname,'PUBLIC') AS role_name, a.privilege_type,
        string_agg(a.field, ',' ORDER BY a.field COLLATE "C") AS fields
    FROM explicit_acl a LEFT JOIN pg_roles r ON r.oid = a.grantee
    WHERE r.rolname IS DISTINCT FROM 'codename_migrator'
    GROUP BY a.oid, role_name, a.privilege_type
)
SELECT relation.relname, relation.access_path,
    coalesce(string_agg(p.role_name || ':' || p.privilege_type || ':' || p.fields, ';'
        ORDER BY p.role_name COLLATE "C", p.privilege_type), '')
FROM relations relation LEFT JOIN privilege_fields p ON p.oid = relation.oid
GROUP BY relation.relname, relation.access_path
ORDER BY relation.relname COLLATE "C";
