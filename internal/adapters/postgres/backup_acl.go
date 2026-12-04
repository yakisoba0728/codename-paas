package postgres

import "context"

const (
	restoreBackupRole     restoreACLViolation = "backup role attributes, membership or ownership"
	restoreBackupSchema   restoreACLViolation = "schema or object ACLs: invalid backup schema privileges"
	restoreBackupObjects  restoreACLViolation = "schema or object ACLs: invalid backup table, sequence, column or routine privileges"
	restoreBackupDefaults restoreACLViolation = "schema or object ACLs: unexpected backup default privileges or missing required grants"
)

// Check the absolute policy in db-backup-acl.sql after applying the three schemas.
// The login's name is deployment-specific. The target inventory separately verifies
// that this sole backup member is the configured previous login or rehearsal reader.
func checkBackupACLPolicy(ctx context.Context, db databaseCatalog) error {
	var violation string
	if err := db.QueryRow(ctx, backupACLPolicy).Scan(&violation); err != nil {
		return databaseError("could not verify restored backup privileges", err)
	}
	switch violation {
	case "":
		return checkBackupDefaultPrivileges(ctx, db)
	case "role":
		return restoreBackupRole
	case "database":
		return restoreRuntimeDDL
	case "schema":
		return restoreBackupSchema
	case "outside":
		return restoreBackupScope
	default:
		return restoreBackupObjects
	}
}

const backupACLPolicy = `
	WITH backup_role AS (
		SELECT * FROM pg_roles WHERE rolname='codename_backup'
	), backup_members AS (
		SELECT m.*, r.rolcanlogin, r.rolinherit, r.rolsuper, r.rolcreatedb,
			r.rolcreaterole, r.rolreplication, r.rolbypassrls
		FROM pg_auth_members m JOIN backup_role b ON b.oid=m.roleid
		JOIN pg_roles r ON r.oid=m.member
	), schemas AS (
		SELECT oid, nspname, nspname IN ('codename','codename_queue','codename_migrations') AS backed_up
		FROM pg_namespace
	), relations AS (
		SELECT c.*, n.nspname, n.backed_up FROM pg_class c JOIN schemas n ON n.oid=c.relnamespace
	), outside_objects AS (
		SELECT nspname, relowner AS owner, relacl AS acl FROM relations WHERE NOT backed_up
		UNION ALL
		SELECT n.nspname, p.proowner, p.proacl FROM pg_proc p JOIN schemas n ON n.oid=p.pronamespace WHERE NOT n.backed_up
		UNION ALL
		SELECT n.nspname, t.typowner, t.typacl FROM pg_type t JOIN schemas n ON n.oid=t.typnamespace WHERE NOT n.backed_up
	)
	SELECT coalesce((SELECT CASE
		WHEN NOT b.rolbypassrls OR b.rolsuper OR b.rolcanlogin OR b.rolinherit
			OR b.rolcreatedb OR b.rolcreaterole OR b.rolreplication
			OR EXISTS (SELECT FROM pg_roles r WHERE starts_with(r.rolname, 'codename_')
				AND r.oid<>b.oid AND r.rolbypassrls)
			OR EXISTS (SELECT FROM pg_auth_members WHERE member=b.oid)
			OR (SELECT count(*) FROM backup_members)<>1
			OR EXISTS (SELECT FROM backup_members m WHERE m.grantor=b.oid
				OR m.admin_option OR m.inherit_option OR NOT m.set_option
				OR NOT m.rolcanlogin OR m.rolinherit OR m.rolsuper OR m.rolcreatedb OR m.rolcreaterole
				OR m.rolreplication OR m.rolbypassrls
				OR EXISTS (SELECT FROM pg_auth_members WHERE member=m.member AND roleid<>b.oid))
			OR EXISTS (SELECT FROM pg_shdepend WHERE refclassid='pg_authid'::regclass
				AND refobjid=b.oid AND deptype='o')
			THEN 'role'
		WHEN has_database_privilege(b.oid,current_database(),'CREATE,TEMPORARY')
			OR EXISTS (SELECT FROM backup_members m WHERE has_database_privilege(m.member,current_database(),'CREATE,TEMPORARY'))
			THEN 'database'
		WHEN (SELECT count(*) FROM schemas WHERE backed_up)<>3
			OR EXISTS (SELECT FROM schemas n WHERE n.backed_up AND (
				NOT has_schema_privilege(b.oid,n.oid,'USAGE')
				OR has_schema_privilege(b.oid,n.oid,'CREATE,USAGE WITH GRANT OPTION')))
			THEN 'schema'
		WHEN EXISTS (SELECT FROM schemas n WHERE NOT n.backed_up
				AND n.nspname NOT IN ('pg_catalog','information_schema')
				AND has_schema_privilege(b.oid,n.oid,'USAGE,CREATE,USAGE WITH GRANT OPTION'))
			OR EXISTS (SELECT FROM outside_objects o WHERE o.owner=b.oid OR EXISTS (
				SELECT FROM aclexplode(o.acl) a WHERE a.grantee=b.oid
					OR (a.grantee=0 AND o.nspname NOT IN ('pg_catalog','information_schema'))))
			THEN 'outside'
		WHEN EXISTS (SELECT FROM relations c WHERE c.backed_up AND c.relkind IN ('r','p','v','m','f')
				AND (NOT has_table_privilege(b.oid,c.oid,'SELECT') OR has_table_privilege(b.oid,c.oid,
					'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION')))
			OR EXISTS (SELECT FROM relations c WHERE c.backed_up AND c.relkind='S'
				AND (NOT has_sequence_privilege(b.oid,c.oid,'SELECT') OR has_sequence_privilege(b.oid,c.oid,
					'USAGE,UPDATE,SELECT WITH GRANT OPTION')))
			OR EXISTS (SELECT FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) p WHERE p.grantee=b.oid)
			OR EXISTS (SELECT FROM pg_proc p JOIN schemas n ON n.oid=p.pronamespace
				WHERE n.backed_up AND has_function_privilege(b.oid,p.oid,'EXECUTE'))
			THEN 'objects'
		ELSE '' END FROM backup_role b),'role')`
