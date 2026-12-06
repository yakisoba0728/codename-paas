//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (f deploymentSupplyFixture) checkRuntimeSecretVersionPins(t *testing.T) {
	scope := f.scope.Ref()
	var service work.ID
	require(t, f.admin.QueryRow(f.ctx, `SELECT id::text FROM codename.services WHERE (org_id,application_id)=($1,$2)`,
		scope.OrganizationID, f.app).Scan((*stringID)(&service)))
	pinnedSecret, latestSecret := newFixtureID(t), newFixtureID(t)
	older, current, rotated := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.secret_refs(org_id,project_id,environment_id,id,secret_key,delivery_mode)
VALUES ($1,$2,$3,$4,'SUPPLY_PINNED','compat'),($1,$2,$3,$5,'SUPPLY_LATEST','compat')`,
		scope.OrganizationID, scope.ProjectID, scope.EnvironmentID, pinnedSecret, latestSecret)
	f.exec(t, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose)
VALUES ($1,$2,$4,1,'runtime'),($1,$2,$6,2,'runtime'),($1,$3,$5,1,'runtime')`,
		scope.OrganizationID, pinnedSecret, latestSecret, older, current, newFixtureID(t))
	f.exec(t, `UPDATE codename.services
SET spec=jsonb_set(spec,'{env}',jsonb_build_object('PINNED',jsonb_build_object('secretRef',$3::text),
    'FOLLOW_LATEST',jsonb_build_object('secretRef',$4::text), 'REGION','local')),
    secret_bindings=jsonb_build_object('PINNED',$5::text)
WHERE (org_id,id)=($1,$2)`, scope.OrganizationID, service, pinnedSecret.String(), latestSecret.String(), older.String())
	f.exec(t, `UPDATE codename.applications app SET spec=jsonb_set(app.spec,ARRAY['services',s.name::text,'env'],s.spec->'env')
FROM codename.services s WHERE (app.org_id,app.id,s.id)=($1,$2,$3)`, scope.OrganizationID, f.app, service)

	image := work.Digest{98}
	input := deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + image.String(), RegistryRef: &f.registry}}
	ref := f.apply(t, input)
	job, err := f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil || len(job.Source.Secrets) != 2 {
		t.Fatal("승인한 공급 작업에 두 런타임 버전이 고정되지 않았습니다")
	}
	approved := make(map[work.ID]ports.SupplySecret)
	for _, pin := range job.Source.Secrets {
		if pin.Service != service || pin.Binding.Purpose != work.RuntimeSecretPurpose {
			t.Fatalf("다른 서비스나 목적의 버전이 승인됐습니다: %+v", pin)
		}
		approved[pin.Binding.SecretID] = pin
	}
	if approved[pinnedSecret].Binding.VersionID != older || approved[latestSecret].Binding.VersionID != current {
		t.Fatalf("승인한 버전과 세대가 다릅니다: %v", approved)
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	message, err := attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	result := ports.SupplyResult{Ref: ref, OCI: &proof}

	f.exec(t, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,2,'runtime')`,
		scope.OrganizationID, latestSecret, rotated)
	_, err = f.intake.Finalize(f.ctx, result)
	expectCode(t, err, errcode.PLAN003)
	var registered int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.revisions WHERE (org_id,origin_operation_id)=($1,$2)`,
		scope.OrganizationID, ref.Operation).Scan(&registered))
	if registered != 0 {
		t.Fatal("승인 뒤 암묵 버전이 교체됐는데 리비전이 등록됐습니다")
	}
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationFailed)
	ref = f.apply(t, input)
	job, err = f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil {
		t.Fatal("시크릿 버전 교체 후 새 공급 작업이 만들어지지 않았습니다")
	}
	message, err = attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(f.signature, message)
	result.Ref = ref
	revision, err := f.intake.Finalize(f.ctx, result)
	require(t, err)
	var pinned, latest string
	require(t, f.admin.QueryRow(f.ctx, `SELECT immutable_spec->'runtimeSecretVersions'->$3::text->>'PINNED',
       immutable_spec->'runtimeSecretVersions'->$3::text->>'FOLLOW_LATEST'
FROM codename.revisions WHERE (org_id,id)=($1,$2)`, scope.OrganizationID, revision, service.String()).Scan(&pinned, &latest))
	if pinned != older.String() || latest != rotated.String() {
		t.Fatalf("리비전의 키별 고정 버전 = %s / %s", pinned, latest)
	}
	var bindings, matching int
	require(t, f.admin.QueryRow(f.ctx, `SELECT count(*),count(*) FILTER (WHERE version_id IN ($4,$5) AND purpose='runtime')
FROM codename.revision_secrets WHERE (org_id,revision_id,service_id)=($1,$2,$3)`,
		scope.OrganizationID, revision, service, older, rotated).Scan(&bindings, &matching))
	if bindings != 2 || matching != 2 {
		t.Fatalf("런타임 고정 버전 행 = %d, 그중 승인된 행 = %d", bindings, matching)
	}
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationSucceeded)
	t.Run("RevokedBaseline", func(t *testing.T) { f.checkRevokedRuntimeSecretBaseline(t, revision, service, rotated) })
}

func (f deploymentSupplyFixture) checkRevokedRuntimeSecretBaseline(t *testing.T, revision, service, revoked work.ID) {
	t.Helper()
	org := f.scope.Ref().OrganizationID
	f.exec(t, `INSERT INTO codename.release_placement_states
    (org_id,project_id,environment_id,application_id,placement_id,active_revision_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,id,$3,$3
FROM codename.placements WHERE (org_id,application_id)=($1,$2)
ON CONFLICT (org_id,placement_id) DO UPDATE SET active_revision_id=$3,last_healthy_revision_id=$3`, org, f.app, revision)
	f.exec(t, `UPDATE codename.secret_versions SET revoked_at=clock_timestamp() WHERE (org_id,id)=($1,$2)`, org, revoked)
	_, err := f.service.Create(f.ctx, plans.CreateRequest{Scope: f.scope, RequestID: model.RequestID(newFixtureID(t)),
		Action: deploy.Action, Target: f.app, IdempotencyKey: newFixtureID(t).String(), Input: deploy.Request{RevisionRef: &revision, BaseGeneration: f.generation(t)}})
	expectCode(t, err, errcode.RUN002)

	// The latest service spec removes the revoked key. The already serving
	// revision still pins it, so planning the replacement must read that baseline.
	f.exec(t, `UPDATE codename.services SET spec=spec #- '{env,FOLLOW_LATEST}' WHERE (org_id,id)=($1,$2)`, org, service)
	f.exec(t, `UPDATE codename.applications app SET spec=app.spec #- ARRAY['services',s.name::text,'env','FOLLOW_LATEST']
FROM codename.services s WHERE (app.org_id,app.id,s.id)=($1,$2,$3)`, org, f.app, service)
	image := work.Digest{99}
	ref := f.apply(t, deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + image.String(), RegistryRef: &f.registry}})
	job, err := f.intake.Load(f.ctx, ref)
	require(t, err)
	if job == nil || len(job.Source.Secrets) != 1 || job.Source.Secrets[0].Binding.VersionID == revoked {
		t.Fatal("폐기 버전이 활성 이력에만 남고 새 배포 승인에서는 빠져야 합니다")
	}
	finishFixtureRelease(t, f.ctx, f.admin, ref.Organization, work.ID(ref.Operation), model.OperationSucceeded)
}
