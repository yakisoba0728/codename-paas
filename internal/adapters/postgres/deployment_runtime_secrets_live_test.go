//go:build integration

package postgres

import (
	"encoding/json"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestRevokedRuntimeSecretBaselineAllowsNewRevisionButCannotBeDeployed(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	db, err := pgx.Connect(ctx, dsn)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, db.Close(t.Context())) })
	_, err = db.Exec(ctx, `
CREATE TEMP TABLE revisions (org_id uuid, application_id uuid, id uuid, source_sha text);
CREATE TEMP TABLE revision_artifacts (org_id uuid, revision_id uuid, artifact_id uuid);
CREATE TEMP TABLE artifact_submissions (org_id uuid, id uuid, digest bytea, registry_id uuid);
CREATE TEMP TABLE registry_accounts (org_id uuid, id uuid, generation bigint);
CREATE TEMP TABLE applications (org_id uuid, id uuid, source_id uuid);
CREATE TEMP TABLE source_connections (org_id uuid, id uuid, generation bigint);
CREATE TEMP TABLE revision_secrets (org_id uuid, revision_id uuid, version_id uuid);
CREATE TEMP TABLE secret_versions (org_id uuid, id uuid, secret_id uuid, version_no bigint, revoked_at timestamptz);
CREATE TEMP TABLE routes (org_id uuid, application_id uuid, id uuid, route_generation bigint, exposure_mode text);`)
	requireOK(t, err)
	org, app, revision := postgresID(materialTestID(1)), postgresID(materialTestID(2)), postgresID(materialTestID(3))
	artifact, registry := postgresID(materialTestID(4)), postgresID(materialTestID(5))
	secret, version := materialTestID(6), postgresID(materialTestID(7))
	oldImage, newImage := work.Digest{1}, work.Digest{2}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO applications VALUES ($1,$2,NULL)", []any{org, app}},
		{"INSERT INTO revisions VALUES ($1,$2,$3,NULL)", []any{org, app, revision}},
		{"INSERT INTO revision_artifacts VALUES ($1,$2,$3)", []any{org, revision, artifact}},
		{"INSERT INTO artifact_submissions VALUES ($1,$2,$3,$4)", []any{org, artifact, oldImage[:], registry}},
		{"INSERT INTO registry_accounts VALUES ($1,$2,1)", []any{org, registry}},
		{"INSERT INTO revision_secrets VALUES ($1,$2,$3)", []any{org, revision, version}},
		{"INSERT INTO secret_versions VALUES ($1,$2,$3,1,now())", []any{org, version, postgresID(secret)}},
	} {
		_, err := db.Exec(ctx, statement.sql, statement.args...)
		requireOK(t, err)
	}
	tx := &tenantTx{queries: sqlgen.New(db)}
	base, desired, _, err := tx.deployVectors(ctx, org, app, work.ID{}, revision, 2, &ports.DeploymentSource{Image: newImage})
	requireOK(t, err)
	if base.Image != oldImage || base.Secrets[secret] != 1 || desired.Image != newImage || len(desired.Secrets) != 0 {
		t.Fatal("폐기 버전의 이력 비교와 새 리비전 인가를 구분하지 못했습니다")
	}
	_, _, _, err = tx.deployVectors(ctx, org, app, revision.Bytes, revision, 2, nil)
	wantError(t, err, errcode.RUN002)
}

func TestDockerRuntimeSecretReservationRequiresRevisionPin(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	db, err := pgx.Connect(ctx, dsn)
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, db.Close(t.Context())) })
	service, revision, org := materialTestID(1), materialTestID(2), materialTestID(3)
	secret, version := materialTestID(4), materialTestID(5)
	for _, tc := range []struct {
		name string
		env  map[string]any
		pins map[string]work.ID
		row  bool
		want bool
	}{
		{"고정 시크릿", map[string]any{"TOKEN": map[string]work.ID{"secretRef": secret}}, map[string]work.ID{"TOKEN": version}, true, true},
		{"리비전 행 없음", map[string]any{"TOKEN": map[string]work.ID{"secretRef": secret}}, map[string]work.ID{"TOKEN": version}, false, false},
		{"고정 키 누락", map[string]any{"TOKEN": map[string]work.ID{"secretRef": secret}}, map[string]work.ID{}, true, false},
		{"일반 환경 값", map[string]any{"TOKEN": "ordinary"}, map[string]work.ID{"TOKEN": version}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := json.Marshal(map[string]any{
				"services":                 map[string]any{"web": map[string]any{"env": tc.env}},
				runtimeSecretVersionsField: map[string]any{service.String(): tc.pins},
			})
			requireOK(t, err)
			var supported bool
			requireOK(t, db.QueryRow(ctx, `
WITH r AS (
    SELECT $1::jsonb AS immutable_spec, $2::uuid AS id, $3::uuid AS org_id, NULL::uuid AS project_id, NULL::uuid AS environment_id
), s AS (SELECT $4::uuid AS id, 'web'::text AS name),
revision_secrets AS (
    SELECT $3::uuid AS org_id, $2::uuid AS revision_id, $4::uuid AS service_id, $5::uuid AS version_id, 'runtime'::text AS purpose
    WHERE $7::boolean
), secret_versions AS (
    SELECT $3::uuid AS org_id, $5::uuid AS id, $6::uuid AS secret_id, 'runtime'::text AS purpose, NULL::timestamptz AS revoked_at
), secret_refs AS (
    SELECT $3::uuid AS org_id, $6::uuid AS id, NULL::timestamptz AS archived_at, false AS needs_review,
           NULL::uuid AS project_id, NULL::uuid AS environment_id
)
SELECT `+dockerReservationEnvironmentPredicate+` FROM r,s`, spec, postgresID(revision), postgresID(org), postgresID(service),
				postgresID(version), postgresID(secret), tc.row).Scan(&supported))
			if supported != tc.want {
				t.Fatalf("최초 Docker 예약 허용=%v, 기대=%v", supported, tc.want)
			}
		})
	}
}
