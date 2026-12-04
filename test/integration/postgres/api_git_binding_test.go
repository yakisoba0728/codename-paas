//go:build integration

package postgres_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	gitSourceField   = "/documents/0/spec/source/git/sourceRef"
	gitRefField      = "/documents/0/spec/source/git/ref"
	gitRegistryField = "/documents/0/spec/build/registryRef"
	gitURLField      = "/documents/0/spec/source/git/url"
)

func (b *imageBinding) checkGitApplication(t *testing.T) {
	key := b.seedSupplyVersion(t, "GIT_BINDING_KEY", "source-key")
	webhook := b.seedSupplyVersion(t, "GIT_BINDING_WEBHOOK", "webhook")
	push := b.seedSupplyVersion(t, "GIT_BINDING_PUSH", "registry-push")
	sourcePlan := server.GitHubSourcePlan{Name: "git-binding", AppId: "11", InstallationId: "12", RepositoryId: "34",
		ApprovedBranch: "main", PrivateKeyRef: server.UID(key), WebhookSecretRef: server.UID(webhook)}
	sourcePath := b.orgPath + "/sources/github/plan"
	b.accepted(t, b.planned(t, sourcePath, sourcePlan))
	source, _ := b.listed(t, b.orgPath+"/sources", sourcePlan.Name)
	registryPlan := server.RegistryPlan{Name: "git-binding", Origin: bindingOrigin, Repository: "binding/git",
		PushCredentialRef: new(server.UID(push))}
	registryPath := b.orgPath + "/registries/plan"
	b.accepted(t, b.planned(t, registryPath, registryPlan))
	registry, _ := b.listed(t, b.orgPath+"/registries", registryPlan.Name)
	t.Run("RejectsInvalidReferences", func(t *testing.T) { b.checkInvalidGitReferences(t, source, registry) })
	t.Run("HidesOtherOrganizations", func(t *testing.T) { b.checkForeignGitReferences(t, source, registry) })

	specPath := b.env + "/spec/plan"
	before := boundGitApplication("stale-source", "main", b.group, source, registry)
	staleSource := b.planned(t, specPath, b.specRequest(t, before))
	sourcePlan.ApprovedBranch, sourcePlan.BaseGeneration = "release", 1
	b.accepted(t, b.planned(t, sourcePath, sourcePlan))
	b.conflicted(t, staleSource, "E-PLAN-003")
	b.requireAbsent(t, "stale-source")

	t.Run("RechecksRegistry", func(t *testing.T) { b.checkStaleGitRegistry(t, source, push) })

	const application = "built"
	doc := boundGitApplication(application, "refs/heads/release", b.group, source, registry)
	plan := b.planned(t, specPath, b.specRequest(t, doc))
	var display []byte
	require(t, b.admin.QueryRow(b.ctx, "SELECT sanitized_diff FROM codename.change_plans WHERE org_id=$1 AND id=$2",
		b.org, work.ID(plan.Metadata.Uid)).Scan(&display))
	var differences []struct{ After string }
	require(t, json.Unmarshal(display, &differences))
	if len(differences) != 1 || differences[0].After != "git-binding (34)" {
		t.Fatal("the Git plan must identify the connection and repository")
	}
	b.accepted(t, plan)
	app, generation := b.application(t, application)
	b.requireColumns(t, app, registry.String(), source.String())

	sourcePlan.BaseGeneration = 2
	b.checkBoundGitSource(t, sourcePlan)
	b.seedDeferredGitBinding(t, app, source, "refs/heads/release")
	sourcePlan.PrivateKeyRef = server.UID(b.seedSupplyVersion(t, "GIT_BINDING_ROTATED_KEY", "source-key"))
	b.accepted(t, b.planned(t, sourcePath, sourcePlan))
	b.requireDeferredGitBinding(t, app, 1, "source key rotation on the same branch")
	sourcePlan.BaseGeneration++
	sourcePlan.ApprovedBranch = "stable"
	b.accepted(t, b.planned(t, sourcePath, sourcePlan))
	b.requireDeferredGitBinding(t, app, 0, "branch change")
	release := b.env + "/applications/" + app.String() + "/releases/plan"
	sha := strings.Repeat("5", 40)
	deploy := map[string]any{"baseGeneration": generation, "git": map[string]string{"sourceSha": sha}}
	b.refused(t, release, deploy, 422, "E-REQ-006")
	current := boundGitApplication(application, "stable", b.group, source, registry)
	b.applySpec(t, current)
	app, generation = b.application(t, application)
	b.requireColumns(t, app, registry.String(), source.String())
	b.seedGitDeploymentInputs(t, source, sha)
	deploy["baseGeneration"] = generation
	b.planned(t, release, deploy)

	b.seedDeferredGitBinding(t, app, source, "refs/heads/stable")
	service := current["spec"].(map[string]any)["services"].(map[string]any)["web"].(map[string]any)
	service["ports"].([]map[string]any)[0]["port"] = 8081
	b.applySpec(t, current)
	b.requireDeferredGitBinding(t, app, 1, "spec reapply with the same source")
	b.applySpec(t, imageApplication(application, bindingImage+":v1", b.group))
	b.requireDeferredGitBinding(t, app, 0, "source change")
	b.requireBinding(t, app, b.registry)
	b.applySpec(t, current)
	b.requireColumns(t, app, registry.String(), source.String())
	b.seedDeferredGitBinding(t, app, source, "refs/heads/stable")
	_, generation = b.application(t, application)
	deletePath := b.env + "/applications/" + app.String() + "/delete/plan"
	b.accepted(t, b.planned(t, deletePath, server.BaseGeneration{BaseGeneration: int(generation)}))
	b.requireDeferredGitBinding(t, app, 0, "application archive")
}

func (b *imageBinding) seedDeferredGitBinding(t *testing.T, app, source work.ID, ref string) {
	t.Helper()
	b.exec(t, `WITH observation AS (
    INSERT INTO codename.trigger_observations(org_id,id,source_id,source_ref,transition_no,observed_sha,observed_at)
    SELECT $1,$4,$3,$5,coalesce(max(transition_no),0)+1,repeat('a',40),clock_timestamp()
    FROM codename.trigger_observations WHERE (org_id,source_id,source_ref)=($1,$3,$5)
    RETURNING org_id,id,source_id,source_ref,transition_no
), blocker AS (
    SELECT id FROM codename.operations WHERE org_id=$1 AND finished_at IS NOT NULL
    ORDER BY created_at DESC,id LIMIT 1
)
INSERT INTO codename.deferred_github_triggers
    (org_id,application_id,source_id,source_ref,transition_no,observation_id,blocking_operation_id)
SELECT observation.org_id,$2,source_id,source_ref,transition_no,observation.id,blocker.id FROM observation,blocker`,
		b.org, app, source, newFixtureID(t), ref)
	b.requireDeferredGitBinding(t, app, 1, "fixture setup")
}

func (b *imageBinding) requireDeferredGitBinding(t *testing.T, app work.ID, want int, action string) {
	t.Helper()
	var count int
	require(t, b.admin.QueryRow(b.ctx, `SELECT count(*) FROM codename.deferred_github_triggers
WHERE (org_id,application_id)=($1,$2)`, b.org, app).Scan(&count))
	if count != want {
		t.Fatalf("deferred GitHub triggers after %s = %d, want %d", action, count, want)
	}
}

func boundGitApplication(name, branch string, group, source, registry work.ID) map[string]any {
	doc := gitApplication(name, branch, group)
	spec := doc["spec"].(map[string]any)
	git := spec["source"].(map[string]any)["git"].(map[string]any)
	git["sourceRef"] = source.String()
	spec["build"] = map[string]any{"strategy": "dockerfile", "registryRef": registry.String()}
	return doc
}

func gitSpecRequest(name string, doc map[string]any) map[string]any {
	return map[string]any{"documents": []any{doc}, "baseGenerations": map[string]int{"Application/" + name: 0}}
}

func (b *imageBinding) checkInvalidGitReferences(t *testing.T, source, registry work.ID) {
	t.Helper()
	const name = "rejected-git"
	refuse := func(doc map[string]any, fields ...string) {
		t.Helper()
		b.refused(t, b.env+"/spec/plan", gitSpecRequest(name, doc), 422, "E-REQ-006", fields...)
	}
	refuse(gitApplication(name, "main", b.group), gitSourceField, gitRegistryField)
	refuse(boundGitApplication(name, "release", b.group, source, registry), gitRefField)
	refuse(boundGitApplication(name, "main", b.group, source, b.registry), gitRegistryField)
	for _, url := range []string{
		"https://user@github.com/example/rejected-git", "https://github.com/example/rejected-git?value=1",
		"https://github.com/example/rejected-git.git", "https://github.com/example/rejected-git/",
		"https://GitHub.com/example/rejected-git",
	} {
		doc := boundGitApplication(name, "main", b.group, source, registry)
		doc["spec"].(map[string]any)["source"].(map[string]any)["git"].(map[string]any)["url"] = url
		refuse(doc, gitURLField)
	}
	outside := boundGitApplication(name, "main", b.group, source, registry)
	outside["spec"].(map[string]any)["source"].(map[string]any)["git"].(map[string]any)["context"] = "../outside"
	refuse(outside, "/documents/0/spec/source/git/context")
	image := imageApplication(name, bindingImage, b.group)
	image["spec"].(map[string]any)["build"] = map[string]any{"strategy": "dockerfile", "registryRef": registry.String()}
	refuse(image, gitRegistryField)
	git := boundGitApplication(name, "main", b.group, source, registry)
	service := git["spec"].(map[string]any)["services"].(map[string]any)["web"].(map[string]any)
	service["build"] = map[string]any{"strategy": "dockerfile", "registryRef": registry.String()}
	refuse(git, "/documents/0/spec/services/web/build/registryRef")
	b.requireAbsent(t, name)
}

func (b *imageBinding) checkForeignGitReferences(t *testing.T, source, registry work.ID) {
	t.Helper()
	foreignSource, foreignRegistry := newFixtureID(t), newFixtureID(t)
	b.exec(t, `INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode)
SELECT $2,id,secret_key,delivery_mode FROM codename.secret_refs WHERE org_id=$1 AND secret_key LIKE 'GIT_BINDING_%'`, b.org, b.other)
	b.exec(t, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose)
SELECT $2,v.secret_id,v.id,v.version_no,v.purpose FROM codename.secret_versions v JOIN codename.secret_refs r
ON (r.org_id,r.id)=(v.org_id,v.secret_id) WHERE v.org_id=$1 AND r.secret_key LIKE 'GIT_BINDING_%'`, b.org, b.other)
	b.exec(t, `INSERT INTO codename.source_connections(org_id,id,name,github_app_id,github_installation_id,repository_id,
    approved_branch,private_key_version_id,webhook_secret_version_id)
SELECT $2,$3,name,github_app_id,github_installation_id,repository_id,approved_branch,private_key_version_id,webhook_secret_version_id
FROM codename.source_connections WHERE org_id=$1 AND id=$4`, b.org, b.other, foreignSource, source)
	b.exec(t, `INSERT INTO codename.registry_accounts(org_id,id,name,origin,repository,push_version_id)
SELECT $2,$3,name,origin,repository,push_version_id FROM codename.registry_accounts WHERE org_id=$1 AND id=$4`,
		b.org, b.other, foreignRegistry, registry)
	const name = "hidden-git"
	refuse := func(source, registry work.ID, field string) map[string]any {
		t.Helper()
		return b.refused(t, b.env+"/spec/plan", gitSpecRequest(name, boundGitApplication(name, "main", b.group, source, registry)),
			422, "E-REQ-006", field)
	}
	if !reflect.DeepEqual(refuse(foreignSource, registry, gitSourceField), refuse(newFixtureID(t), registry, gitSourceField)) ||
		!reflect.DeepEqual(refuse(source, foreignRegistry, gitRegistryField), refuse(source, newFixtureID(t), gitRegistryField)) {
		t.Fatal("another organization's references have a different refusal from missing references")
	}
}

func (b *imageBinding) checkStaleGitRegistry(t *testing.T, source, push work.ID) {
	t.Helper()
	const name = "stale-registry"
	input := server.RegistryPlan{Name: name, Origin: bindingOrigin, Repository: "binding/stale", PushCredentialRef: new(server.UID(push))}
	path := b.orgPath + "/registries/plan"
	b.accepted(t, b.planned(t, path, input))
	registry, _ := b.listed(t, b.orgPath+"/registries", name)
	plan := b.planned(t, b.env+"/spec/plan", gitSpecRequest(name, boundGitApplication(name, "release", b.group, source, registry)))
	input.BaseGeneration, input.PushCredentialRef = 1, nil
	b.accepted(t, b.planned(t, path, input))
	b.conflicted(t, plan, "E-PLAN-003")
	b.requireAbsent(t, name)
}

func (b *imageBinding) checkBoundGitSource(t *testing.T, input server.GitHubSourcePlan) {
	t.Helper()
	path := b.orgPath + "/sources/github/plan"
	changed := input
	changed.InstallationId = "98"
	b.refused(t, path, changed, 409, "E-RES-002")
	changed = input
	changed.RepositoryId = "99"
	b.refused(t, path, changed, 409, "E-RES-002")
}

func (b *imageBinding) seedGitDeploymentInputs(t *testing.T, source work.ID, sha string) {
	t.Helper()
	b.accepted(t, b.planned(t, b.orgPath+"/servers/plan", map[string]any{"name": "binding-builder", "baseGeneration": 0,
		"spec": map[string]any{"roles": []string{"builder"}, "network": map[string]any{"provider": "byo"}}}))
	builder, _ := b.listed(t, b.orgPath+"/servers", "binding-builder")
	b.accepted(t, b.planned(t, b.orgPath+"/build-pools/plan", server.BuildPoolPlan{Name: "binding-pool",
		Spec: server.BuildPoolSpec{Architecture: "amd64", MaxConcurrent: 1, ServerRefs: []server.UID{server.UID(builder)}}}))
	// The fixture supplies the observed head that GitHub intake would record before a Git deploy.
	b.exec(t, `INSERT INTO codename.trigger_observations(org_id,id,source_id,source_ref,observed_sha,observed_at,transition_no)
VALUES ($1,$2,$3,'refs/heads/stable',$4,clock_timestamp(),1)`, b.org, newFixtureID(t), source, sha)
	b.exec(t, `INSERT INTO codename.trigger_observation_heads(org_id,source_id,source_ref,head_sha,transition_no)
VALUES ($1,$2,'refs/heads/stable',$3,1)`, b.org, source, sha)
}
