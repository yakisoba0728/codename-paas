//go:build integration

package postgres_test

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
)

func (f *apiFixture) checkObservedGitPlan(t *testing.T, admin *pgx.Conn, ref model.ScopeRef, app, revision work.ID, path, token string) {
	t.Helper()
	org, project, env := ref.OrganizationID.String(), ref.ProjectID.String(), ref.EnvironmentID.String()
	key, hook := newFixtureID(t).String(), newFixtureID(t).String()
	source, observation := newFixtureID(t).String(), newFixtureID(t).String()
	sha := strings.Repeat("4", 40)
	for _, secret := range []struct{ id, purpose, name string }{
		{key, "source-key", "RELEASE_SOURCE_KEY"}, {hook, "webhook", "RELEASE_SOURCE_HOOK"},
	} {
		secretRef := newFixtureID(t)
		_, err := admin.Exec(f.ctx, `INSERT INTO codename.secret_refs (org_id,id,project_id,environment_id,secret_key,delivery_mode)
VALUES ($1,$2,$3,$4,$5,'file')`, org, secretRef.String(), project, env, secret.name)
		require(t, err)
		_, err = admin.Exec(f.ctx, `INSERT INTO codename.secret_versions (org_id,id,secret_id,version_no,purpose)
VALUES ($1,$2,$3,1,$4)`, org, secret.id, secretRef.String(), secret.purpose)
		require(t, err)
	}
	for _, entry := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,private_key_version_id,webhook_secret_version_id)
VALUES ($1,$2,'release-git','11','12','13','main',$3,$4)`, []any{org, source, key, hook}},
		{`INSERT INTO codename.trigger_observations (org_id,id,source_id,source_ref,observed_sha,observed_at,transition_no)
VALUES ($1,$2,$3,'refs/heads/main',$4,clock_timestamp(),1)`, []any{org, observation, source, sha}},
		{`INSERT INTO codename.trigger_observation_heads (org_id,source_id,source_ref,head_sha,transition_no,lookup_started_at)
VALUES ($1,$2,'refs/heads/main',$3,1,clock_timestamp())`, []any{org, source, sha}},
		{`UPDATE codename.applications SET source_id=$1 WHERE org_id=$2 AND id=$3`, []any{source, org, app.String()}},
		{`UPDATE codename.artifact_submissions SET source_sha=$1 WHERE org_id=$2 AND application_id=$3`, []any{sha, org, app.String()}},
		{`UPDATE codename.revisions SET source_sha=$1 WHERE org_id=$2 AND application_id=$3 AND id=$4`, []any{sha, org, app.String(), revision.String()}},
	} {
		_, err := admin.Exec(f.ctx, entry.query, entry.args...)
		require(t, err)
	}
	for _, fixture := range []struct {
		sha    string
		status int
	}{{sha, 201}, {strings.Repeat("5", 40), 422}} {
		f.callHeaders(t, false, "POST", path+"/releases/plan", token, map[string]any{
			"baseGeneration": 1, "git": map[string]string{"sourceSha": fixture.sha},
		}, map[string]string{"Idempotency-Key": rand.Text()}, fixture.status, nil)
	}
	t.Log("REST Git 입력: 승인 브랜치에서 관측하고 아티팩트와 일치한 SHA만 기존 리비전으로 해결")
}
