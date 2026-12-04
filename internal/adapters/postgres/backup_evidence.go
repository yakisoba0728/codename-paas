package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

var ErrRestoreEvidence = errors.New("restored database differs from the signed backup evidence")

func restoreEvidenceMismatch(detail string) error {
	return errcode.New(errcode.BACKUP001, fmt.Errorf("%w: %s", ErrRestoreEvidence, detail))
}

// CaptureBackupEvidence holds the same snapshot open for both the catalog checks and pg_dump.
func CaptureBackupEvidence(ctx context.Context, connection string, dump func(context.Context, string) error) (ports.BackupDatabaseEvidence, error) {
	conn, err := pgx.Connect(ctx, connection)
	if err != nil {
		return ports.BackupDatabaseEvidence{}, databaseError("could not open the backup snapshot connection", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = conn.Close(cleanup)
	}()
	var evidence ports.BackupDatabaseEvidence
	err = pgx.BeginTxFunc(ctx, conn, databaseEvidenceSnapshot, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE codename_backup"); err != nil {
			return databaseError("could not assume the backup role for evidence", err)
		}
		var snapshot string
		if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
			return databaseError("could not export the backup snapshot", err)
		}
		var err error
		evidence, err = readDatabaseEvidence(ctx, tx)
		if err != nil {
			return err
		}
		evidence.CheckpointSigning, err = archivedCheckpointKey(ctx, tx)
		if err != nil {
			return err
		}
		return dump(ctx, snapshot)
	})
	return evidence, err
}

var databaseEvidenceSnapshot = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}

func checkRestoredDatabaseEvidence(ctx context.Context, dsn string, expected ports.BackupDatabaseEvidence) error {
	return onExternalDatabase(ctx, dsn, 20*time.Minute, func(ctx context.Context, conn *pgx.Conn) error {
		return pgx.BeginTxFunc(ctx, conn, databaseEvidenceSnapshot, func(tx pgx.Tx) error {
			return verifyRestoredDatabaseEvidence(ctx, tx, expected)
		})
	})
}

func verifyRestoredDatabaseEvidence(ctx context.Context, tx pgx.Tx, expected ports.BackupDatabaseEvidence) error {
	if err := checkRestoredTenantBoundaries(ctx, tx); err != nil {
		return err
	}
	catalog, err := archivedCatalogDigest(ctx, tx)
	if err != nil {
		return err
	}
	if catalog != expected.Catalog {
		return restoreEvidenceMismatch("schema or object ACLs, RLS or FORCE RLS")
	}
	rows, err := archivedRowCounts(ctx, tx)
	if err != nil {
		return err
	}
	if rows != expected.Rows {
		return restoreEvidenceMismatch("organization row counts")
	}
	return nil
}

func checkRestoredTenantBoundaries(ctx context.Context, tx pgx.Tx) error {
	var intact bool
	err := tx.QueryRow(ctx, `SELECT NOT EXISTS (
		SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname IN ('codename','codename_queue') AND c.relkind IN ('r','p')
			AND (c.relowner<>'codename_migrator'::regrole OR NOT (c.relrowsecurity AND c.relforcerowsecurity))
	)`).Scan(&intact)
	if err != nil {
		return databaseError("could not verify restored tenant RLS", err)
	}
	if !intact {
		return restoreEvidenceMismatch("tenant table ownership, RLS or FORCE RLS")
	}
	return nil
}

const archiveCatalog = `
	WITH schemas AS (
		SELECT oid, nspname, nspowner, nspacl FROM pg_namespace
		WHERE nspname IN ('codename', 'codename_queue', 'codename_migrations')
	), relations AS (
		SELECT c.*, s.nspname FROM pg_class c JOIN schemas s ON s.oid=c.relnamespace
		WHERE c.relkind IN ('r','p','v','m','S','f')
	), entries AS (
		SELECT json_build_array('schema', nspname, pg_get_userbyid(nspowner), ARRAY(
			SELECT a::text FROM unnest(coalesce(nspacl, acldefault('n', nspowner))) a ORDER BY a::text COLLATE "C"))::text AS entry FROM schemas
		UNION ALL
		SELECT json_build_array('relation', nspname, relname, relkind, pg_get_userbyid(relowner),
			relrowsecurity, relforcerowsecurity, ARRAY(
			SELECT a::text FROM unnest(coalesce(relacl, acldefault(CASE WHEN relkind='S' THEN 's'::"char" ELSE 'r'::"char" END, relowner))) a ORDER BY a::text COLLATE "C"))::text FROM relations
		UNION ALL
		SELECT json_build_array('column', nspname, relname, attname, ARRAY(
			SELECT a::text FROM unnest(attacl) a ORDER BY a::text COLLATE "C"))::text
			FROM relations JOIN pg_attribute ON attrelid=relations.oid WHERE attacl IS NOT NULL AND NOT attisdropped
		UNION ALL
		SELECT json_build_array('routine', nspname, proname, pg_get_function_identity_arguments(p.oid),
			pg_get_userbyid(proowner), ARRAY(SELECT a::text FROM unnest(coalesce(proacl, acldefault('f', proowner))) a ORDER BY a::text COLLATE "C"))::text
			FROM pg_proc p JOIN schemas ON schemas.oid=pronamespace
		UNION ALL
		SELECT json_build_array('type', nspname, typname, pg_get_userbyid(typowner),
			ARRAY(SELECT a::text FROM unnest(typacl) a ORDER BY a::text COLLATE "C"))::text
			FROM pg_type t JOIN schemas ON schemas.oid=typnamespace WHERE typacl IS NOT NULL
		UNION ALL
		-- A schema-scoped pg_dump carries only default ACLs attached to those schemas.
		SELECT json_build_array('default ACL', nspname, pg_get_userbyid(defaclrole), defaclobjtype,
			ARRAY(SELECT a::text FROM unnest(defaclacl) a ORDER BY a::text COLLATE "C"))::text
			FROM pg_default_acl JOIN schemas ON schemas.oid=defaclnamespace
		UNION ALL
		-- pg_restore can nest an equivalent predicate differently. The pretty form prints both trees alike.
		SELECT json_build_array('policy', nspname, relname, polname, polcmd, polpermissive, ARRAY(
			SELECT pg_get_userbyid(actor)::text FROM unnest(polroles) actor ORDER BY pg_get_userbyid(actor)::text COLLATE "C"),
			pg_get_expr(polqual, polrelid, true), pg_get_expr(polwithcheck, polrelid, true))::text
			FROM pg_policy JOIN relations ON relations.oid=polrelid
	) SELECT entry FROM entries ORDER BY entry COLLATE "C"`

func readDatabaseEvidence(ctx context.Context, tx pgx.Tx) (ports.BackupDatabaseEvidence, error) {
	catalog, err := archivedCatalogDigest(ctx, tx)
	if err != nil {
		return ports.BackupDatabaseEvidence{}, err
	}
	rows, err := archivedRowCounts(ctx, tx)
	return ports.BackupDatabaseEvidence{Catalog: catalog, Rows: rows}, err
}

func archivedCatalogDigest(ctx context.Context, tx pgx.Tx) (work.Digest, error) {
	if _, err := tx.Exec(ctx, "SET LOCAL search_path=pg_catalog,pg_temp"); err != nil {
		return work.Digest{}, databaseError("could not set the backup evidence search path", err)
	}
	if err := checkBackupDefaultPrivileges(ctx, tx); err != nil {
		return work.Digest{}, err
	}
	catalog, err := tx.Query(ctx, archiveCatalog)
	if err != nil {
		return work.Digest{}, databaseError("could not read archived ACL and row security state", err)
	}
	entries, err := pgx.CollectRows(catalog, pgx.RowTo[string])
	if err != nil {
		return work.Digest{}, databaseError("could not read archived ACL and row security state", err)
	}
	encoded, _ := json.Marshal(entries)
	return sha256.Sum256(encoded), nil
}

func checkBackupDefaultPrivileges(ctx context.Context, tx pgx.Tx) error {
	var allowed bool
	// Each of the three schemas needs one table and one sequence grant.
	err := tx.QueryRow(ctx, `SELECT count(*)=6
			AND count(DISTINCT (d.defaclnamespace,d.defaclobjtype))=6
			AND bool_and(d.defaclrole='codename_migrator'::regrole
				AND coalesce(n.nspname IN ('codename','codename_queue','codename_migrations'),false)
				AND d.defaclobjtype IN ('r','S') AND a.privilege_type='SELECT' AND NOT a.is_grantable)
		FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
		CROSS JOIN LATERAL aclexplode(d.defaclacl) a
		WHERE a.grantee='codename_backup'::regrole`).Scan(&allowed)
	if err != nil {
		return databaseError("could not verify archived default privileges", err)
	}
	if !allowed {
		return restoreEvidenceMismatch("schema or object ACLs: unexpected backup default privileges or missing required grants")
	}
	return nil
}

type archiveRelation struct {
	Schema, Name, Organization string
}

func archivedRowCounts(ctx context.Context, tx pgx.Tx) (work.Digest, error) {
	rows, err := tx.Query(ctx, `
		SELECT n.nspname::text AS schema, c.relname::text AS name, CASE
			WHEN a.attname IS NOT NULL THEN 'org_id'
			WHEN n.nspname='codename' AND c.relname='organizations' THEN 'id' ELSE '' END AS organization
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='org_id' AND a.attnum>0 AND NOT a.attisdropped
		WHERE n.nspname IN ('codename','codename_queue','codename_migrations')
			AND c.relkind IN ('r','p') AND NOT c.relispartition
		ORDER BY n.nspname::text COLLATE "C", c.relname::text COLLATE "C"`)
	if err != nil {
		return work.Digest{}, databaseError("could not list archived tables", err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowToStructByName[archiveRelation])
	if err != nil {
		return work.Digest{}, databaseError("could not list archived tables", err)
	}
	digest := sha256.New()
	encode := json.NewEncoder(digest)
	for _, table := range tables {
		if err := encode.Encode(table); err != nil {
			return work.Digest{}, err
		}
		if err := appendArchivedTableCounts(ctx, tx, encode, table); err != nil {
			return work.Digest{}, err
		}
	}
	return work.Digest(digest.Sum(nil)), nil
}

func appendArchivedTableCounts(ctx context.Context, tx pgx.Tx, encode *json.Encoder, table archiveRelation) error {
	relation := pgx.Identifier{table.Schema, table.Name}.Sanitize()
	query := "SELECT ''::text, count(*) FROM " + relation
	if table.Organization != "" {
		column := pgx.Identifier{table.Organization}.Sanitize()
		query = "SELECT coalesce(" + column + "::text, '') COLLATE \"C\", count(*) FROM " + relation + " GROUP BY 1 ORDER BY 1"
	}
	rows, err := tx.Query(ctx, query)
	if err != nil {
		return databaseError("could not count archived organization rows", err)
	}
	var count struct {
		Organization string
		Rows         int64
	}
	_, err = pgx.ForEachRow(rows, []any{&count.Organization, &count.Rows}, func() error { return encode.Encode(count) })
	return databaseError("could not count archived organization rows", err)
}
