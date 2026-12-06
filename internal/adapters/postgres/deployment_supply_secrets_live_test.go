package postgres

import (
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestSourceSecretReviewChecksLimitsAndPurpose(t *testing.T) {
	ctx, tx := migratedAdapterTx(t)
	ref := scopeA.Ref()
	ref.ProjectID, ref.EnvironmentID = workID(projectA), workID(environmentA)
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	org, project, environment := postgresID(ref.OrganizationID), postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)
	app, service, build := materialTestID(31), materialTestID(32), materialTestID(33)
	migratedAdapterExec(t, ctx, tx, `INSERT INTO applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES ($1,$2,$3,$4,'supply-secret-limits',sha256('supply-secret-limits'),'{}')`, org, project, environment, postgresID(app))
	migratedAdapterExec(t, ctx, tx, `INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ($1,$2,$3,$4,$5,'web','replicated','{}')`, org, project, environment, postgresID(app), postgresID(service))
	migratedAdapterExec(t, ctx, tx, `WITH refs AS (
    INSERT INTO secret_refs (org_id,project_id,environment_id,id,secret_key,delivery_mode)
    SELECT $1,$2,$3,gen_random_uuid(),'RUNTIME_LIMIT_'||i,'file' FROM generate_series(1,$6::integer) i
    RETURNING id,secret_key
), versions AS (
    INSERT INTO secret_versions(org_id,secret_id,id,version_no,purpose)
    SELECT $1,id,gen_random_uuid(),1,'runtime' FROM refs
)
UPDATE services SET spec=jsonb_build_object('env',(
    SELECT jsonb_object_agg(secret_key,jsonb_build_object('secretRef',id)) FROM refs))
WHERE (org_id,application_id,id)=($1,$4,$5)`, org, project, environment, postgresID(app), postgresID(service), work.MaxRuntimeSecrets+1)
	migratedAdapterExec(t, ctx, tx, `INSERT INTO secret_refs(org_id,project_id,environment_id,id,secret_key,delivery_mode)
VALUES ($1,$2,$3,$4,'SOURCE_BUILDER_FILE','file')`, org, project, environment, postgresID(build))
	migratedAdapterExec(t, ctx, tx, `INSERT INTO secret_versions(org_id,secret_id,id,version_no,purpose)
VALUES ($1,$2,$3,1,'build')`, org, postgresID(build), postgresID(materialTestID(34)))

	q := sqlgen.New(tx)
	requireOK(t, q.BindTenantScope(ctx, sqlgen.BindTenantScopeParams{OrgID: org,
		SubjectID: postgresID(work.ID(scope.Subject().ID())), InstallationID: postgresID(ref.InstallationID)}))
	db := &tenantTx{raw: tx, queries: q, session: session{scope: scope}}
	review := func(git *ports.DeploymentGitSource) ([]ports.SupplySecret, error) {
		t.Helper()
		migratedAdapterExec(t, ctx, tx, "SET LOCAL ROLE codename_api")
		bindings, err := db.supplySecrets(ctx, app, git)
		migratedAdapterExec(t, ctx, tx, "RESET ROLE")
		return bindings, err
	}
	bindings, err := review(nil)
	wantError(t, err, errcode.RUN002)
	if len(bindings) != 0 {
		t.Fatal("참조 상한을 넘은 승인에서 일부 버전을 반환했습니다")
	}
	migratedAdapterExec(t, ctx, tx, `UPDATE services SET spec=spec #- '{env,RUNTIME_LIMIT_501}' WHERE (org_id,id)=($1,$2)`, org, postgresID(service))
	bindings, err = review(nil)
	requireOK(t, err)
	if len(bindings) != work.MaxRuntimeSecrets {
		t.Fatalf("한도에 해당하는 런타임 참조가 %d개입니다", len(bindings))
	}
	migratedAdapterExec(t, ctx, tx, `UPDATE services SET spec=jsonb_build_object('env',jsonb_build_object('RUNTIME',spec->'env'->'RUNTIME_LIMIT_1',
    'SAME_VERSION',spec->'env'->'RUNTIME_LIMIT_1')) WHERE (org_id,id)=($1,$2)`, org, postgresID(service))
	var git ports.DeploymentGitSource
	git.Build.Secrets = []work.ID{build, build}
	bindings, err = review(&git)
	requireOK(t, err)
	purposes := make(map[ports.SecretPurpose]ports.SupplySecret)
	for _, binding := range bindings {
		if binding.Service != service || binding.Generation != 1 {
			t.Fatalf("다른 서비스나 세대의 버전이 승인됐습니다: %+v", binding)
		}
		purposes[binding.Binding.Purpose] = binding
	}
	if len(bindings) != 2 || purposes["build"].Binding.SecretID != build || purposes[work.RuntimeSecretPurpose].Binding.SecretID == build {
		t.Fatalf("런타임 참조와 빌드 자료가 각각 한 번 승인되어야 합니다: %v", bindings)
	}
	git.Build.Secrets = []work.ID{purposes[work.RuntimeSecretPurpose].Binding.SecretID}
	bindings, err = review(&git)
	wantError(t, err, errcode.RUN002)
	if len(bindings) != 0 {
		t.Fatal("런타임 전용 버전을 빌드에 승인했습니다")
	}
	migratedAdapterExec(t, ctx, tx, `INSERT INTO services(org_id,project_id,environment_id,application_id,id,name,availability,spec)
SELECT $1,$2,$3,$4,gen_random_uuid(),'extra-'||i,'replicated','{}' FROM generate_series(1,50) i`, org, project, environment, postgresID(app))
	bindings, err = review(nil)
	wantError(t, err, errcode.RUN002)
	if len(bindings) != 0 {
		t.Fatal("서비스 수가 승인 한도를 넘었는데 일부 버전을 반환했습니다")
	}
}
