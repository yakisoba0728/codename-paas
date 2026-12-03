//go:build integration

package postgres_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/testkit"
)

func TestConnectorGatewayBindingUpgrade(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	version := migrationVersion(t, root, "_connector_gateway_binding.sql")
	envfile := migrationEnv(t, dsns["migrator"], "codename_migrator")
	migrate := func(args ...string) {
		t.Helper()
		run(t, ctx, os.Getenv("CN_TEST_GOOSE"), append([]string{"-env", envfile, "-dir", filepath.Join(root, "db/migrations"),
			"-table", "codename_migrations.goose_db_version"}, args...)...)
	}
	migrate("up-to", strconv.FormatInt(version-1, 10))
	execute(t, ctx, admin, "SET search_path = codename, pg_catalog")
	exec := func(sql string, args ...any) {
		t.Helper()
		_, err := admin.Exec(ctx, sql, args...)
		require(t, err)
	}

	install, org, project, env := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	approved, missing, mismatched := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	exec("INSERT INTO installations (id, access_profile, isolation_profile, management_origin) VALUES ($1,'local','standard','https://admin.example.test')", install)
	exec("INSERT INTO organizations (id, installation_id, name) VALUES ($1,$2,'binding-org')", org, install)
	exec("INSERT INTO projects (org_id,id,name) VALUES ($1,$2,'binding-project')", org, project)
	exec("INSERT INTO environments (org_id,project_id,id,name) VALUES ($1,$2,$3,'binding-env')", org, project, env)
	exec("INSERT INTO clusters (org_id,id,name,distribution) VALUES ($1,$2,'approved','k3s'),($1,$3,'missing','k3s'),($1,$4,'mismatched','k3s')",
		org, approved, missing, mismatched)
	exec(`
INSERT INTO cluster_bindings (org_id,project_id,environment_id,cluster_id,namespace,gateway_namespace,gateway_name)
SELECT $1,$2,$3,id,'app','infra','gateway' FROM clusters WHERE org_id=$1`, org, project, env)
	exec(`
INSERT INTO change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
    typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT $1,created.id,$2,'human','planClusterConnect','Cluster',created.cluster,sha256('input'),sha256('diff'),sha256('plan'),
    jsonb_build_object('projectRef',$3::text,'environmentRef',$4::text,'namespace','app',
        'gatewayNamespace','infra','gatewayName',created.gateway,'gatewayListener','websecure'),
    '[]',0,1,1,'sensitive','instant',1,'Applied',now()+interval '10 minutes'
FROM (VALUES ($5::uuid,$6::uuid,'gateway'),($7::uuid,$8::uuid,'other-gateway')) AS created(id,cluster,gateway)`,
		org, newFixtureID(t), project.String(), env.String(), newFixtureID(t), approved, newFixtureID(t), mismatched)

	migrate("up-to", strconv.FormatInt(version, 10))
	var restored, blocked, policies int
	require(t, admin.QueryRow(ctx, `
SELECT count(*) FILTER (WHERE cluster_id=$1 AND gateway_listener='websecure'),
    count(*) FILTER (WHERE cluster_id<>$1 AND gateway_listener IS NULL)
FROM cluster_bindings WHERE org_id=$2`, approved, org).Scan(&restored, &blocked))
	require(t, admin.QueryRow(ctx, `
SELECT count(*) FROM pg_policies WHERE schemaname='codename' AND policyname LIKE 'cluster_listener_migration_%'`).Scan(&policies))
	if restored != 1 || blocked != 2 || policies != 0 {
		t.Fatalf("listener migration restored %d, left %d unapproved, and retained %d temporary policies", restored, blocked, policies)
	}
}
