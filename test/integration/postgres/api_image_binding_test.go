//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

const (
	bindingOrigin = "https://registry.example.test"
	bindingImage  = "registry.example.test/binding/app"
)

// imageBinding declares everything an image application needs through the product REST surface.
type imageBinding struct {
	*supplyFixture
	signer                                        ed25519.PrivateKey
	project, environment, server, group, registry work.ID
	// web is the application the deployment declares, and revision the revision its deployment recorded.
	web, revision work.ID
	env           string
}

// TestPostgresImageBindingREST walks an image application from its declaration to an accepted deployment
// with REST calls only. The one row written directly is the node's enrolled agent, which a node creates over
// the gateway and no REST call can.
func TestPostgresImageBindingREST(t *testing.T) {
	ctx, admin, dsns := migratedPostgres(t)
	public, private, err := ed25519.GenerateKey(nil)
	require(t, err)
	b := &imageBinding{signer: private}
	b.supplyFixture = startSupplyFixture(t, ctx, admin, dsns, nil, func(f *supplyFixture, releases *bootstrap.ReleaseDependencies) {
		directory := t.TempDir()
		require(t, os.Chmod(directory, 0700))
		releases.GitHubIntake = cpipc.Endpoint{Path: filepath.Join(directory, "intake.sock"), PeerUID: uint32(os.Geteuid()) + 1}
		releases.GitHubPrincipal = model.SubjectID(f.installation)
		releases.SupplyIntake = &bootstrap.SupplyIntakeConfig{OCIVerifier: attestation.OCIKeys(
			func(work.ID, work.ID, work.Generation) (ed25519.PublicKey, bool) { return public, true })}
	})
	b.declareEnvironment(t)
	t.Run("DeploysFromRESTAlone", b.checkDeployment)
	t.Run("RefusesUnmatchedImages", b.checkUnmatchedImages)
	t.Run("HidesOtherOrganizations", b.checkOtherOrganization)
	t.Run("KeepsBindingAndPinsDigest", b.checkPinnedDigest)
	t.Run("RebindsAndRollsBack", b.checkRebinding)
	t.Run("RefusesAccountChangeBeforeApply", b.checkAccountChangeBeforeApply)
	t.Run("GuardsBoundAccount", b.checkBoundAccount)
	t.Run("BindsUnboundApplication", b.checkUnboundApplication)
	t.Run("BindsGitApplications", b.checkGitApplication)
}

func (b *imageBinding) planned(t *testing.T, path string, body any) server.ChangePlan {
	t.Helper()
	var plan server.ChangePlan
	b.callHeaders(t, false, "POST", path, b.bearer, body, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	return plan
}

// accepted applies the plan as its author. Like the CLI, it proves fresh MFA when the plan says its apply asks for it.
func (b *imageBinding) accepted(t *testing.T, plan server.ChangePlan) server.Operation {
	t.Helper()
	proof := ""
	if stepUpRequired(plan) {
		proof = b.applyStepUp(t, plan)
	}
	return b.applied(t, plan, proof)
}

func stepUpRequired(plan server.ChangePlan) bool {
	return plan.Status != nil && slices.ContainsFunc(plan.Status.Conditions, func(condition server.Condition) bool {
		return condition.Type == "ApplyStepUpRequired" && condition.Status == "True"
	})
}

// applied applies the plan as its author, with the action proof if one is given.
func (b *imageBinding) applied(t *testing.T, plan server.ChangePlan, proof string) server.Operation {
	t.Helper()
	headers := map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}
	if proof != "" {
		headers["Codename-Step-Up"] = proof
	}
	var operation server.Operation
	b.callHeaders(t, false, "POST", "/api/v1/change-plans/"+work.ID(plan.Metadata.Uid).String()+"/apply", b.bearer, map[string]any{},
		headers, 202, &operation)
	return operation
}

// applyStepUp proves the apply of plan the way the CLI does, through the challenge and verify endpoints.
func (b *imageBinding) applyStepUp(t *testing.T, plan server.ChangePlan) string {
	t.Helper()
	digest, err := plans.ParseIfMatch(`"` + plan.Status.Digest + `"`)
	require(t, err)
	scope := model.ScopeRef{InstallationID: b.installation, OrganizationID: b.org}
	if plan.Metadata.Project != nil {
		scope.ProjectID = work.ID(*plan.Metadata.Project)
	}
	if plan.Metadata.Environment != nil {
		scope.EnvironmentID = work.ID(*plan.Metadata.Environment)
	}
	intent, err := plans.ApplyIntent(model.ChangePlan{ID: model.PlanID(plan.Metadata.Uid), Digest: digest}, plans.Metadata{
		Resource: ports.ScopedResource{Scope: scope, Resource: work.ResourceRef{ID: work.ID(plan.Spec.SubjectRef.Uid)}},
	}, work.ID{})
	require(t, err)
	return b.supplyStepUp(t, intent)
}

// listed finds a resource by name in a collection and returns its identity and generation.
func (b *imageBinding) listed(t *testing.T, path, name string) (work.ID, int64) {
	t.Helper()
	var page struct {
		Items []struct {
			Uid, Name string
			Metadata  struct {
				Uid, Name  string
				Generation int64
			}
		}
	}
	b.call(t, false, "GET", path, b.bearer, nil, 200, &page)
	for _, item := range page.Items {
		if item.Name == name || item.Metadata.Name == name {
			var found work.ID
			require(t, (*stringID)(&found).Scan(item.Uid+item.Metadata.Uid))
			return found, item.Metadata.Generation
		}
	}
	t.Fatalf("%s does not list %q", path, name)
	return work.ID{}, 0
}

func declaration(kind, name string, spec map[string]any) map[string]any {
	return map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": kind, "metadata": map[string]any{"name": name}, "spec": spec}
}

func imageApplication(name, image string, group work.ID) map[string]any {
	return application(name, map[string]any{"image": image}, group)
}

func gitApplication(name, ref string, group work.ID) map[string]any {
	return application(name, map[string]any{"git": map[string]any{"url": "https://github.com/example/" + name, "ref": ref}}, group)
}

func application(name string, source map[string]any, group work.ID) map[string]any {
	return declaration("Application", name, map[string]any{
		"source": source,
		"services": map[string]any{"web": map[string]any{"type": "web", "availability": "replicated",
			"ports": []map[string]any{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": group.String(), "replicas": 1}},
	})
}

// newApplication plans an application the environment does not hold, without the diff call that would refuse the
// documents first.
func newApplication(name, image string, group work.ID) map[string]any {
	return map[string]any{"documents": []any{imageApplication(name, image, group)}, "baseGenerations": map[string]int{"Application/" + name: 0}}
}

// specRequest gives the documents the base generations the server reports for them.
func (b *imageBinding) specRequest(t *testing.T, documents ...map[string]any) map[string]any {
	t.Helper()
	var difference struct {
		BaseGenerations map[string]int `json:"baseGenerations"`
	}
	b.call(t, false, "POST", b.env+"/spec/diff", b.bearer, map[string]any{"documents": documents}, 200, &difference)
	return map[string]any{"documents": documents, "baseGenerations": difference.BaseGenerations}
}

func (b *imageBinding) applySpec(t *testing.T, documents ...map[string]any) {
	t.Helper()
	b.accepted(t, b.planned(t, b.env+"/spec/plan", b.specRequest(t, documents...)))
}

func (b *imageBinding) registerRegistry(t *testing.T, name, repository string) work.ID {
	t.Helper()
	b.accepted(t, b.planned(t, b.orgPath+"/registries/plan", map[string]any{
		"name": name, "origin": bindingOrigin, "repository": repository, "baseGeneration": 0}))
	registry, _ := b.listed(t, b.orgPath+"/registries", name)
	return registry
}

func (b *imageBinding) declareEnvironment(t *testing.T) {
	t.Helper()
	project := b.planned(t, b.orgPath+"/projects/plan", map[string]any{"name": "binding", "baseGeneration": 0})
	if stepUpRequired(project) {
		t.Fatal("a project plan says its apply asks for fresh MFA")
	}
	b.accepted(t, project)
	b.project, _ = b.listed(t, b.orgPath+"/projects", "binding")
	projects := b.orgPath + "/projects/" + b.project.String()
	// Creating an environment without protection asks for fresh MFA, so the plan has to say so for the CLI to prove it.
	unprotected := b.planned(t, projects+"/environments/plan", map[string]any{"name": "live", "baseGeneration": 0, "protected": false})
	if !stepUpRequired(unprotected) {
		t.Fatal("the plan of an unprotected environment does not say that its apply asks for fresh MFA")
	}
	b.accepted(t, unprotected)
	b.environment, _ = b.listed(t, projects+"/environments", "live")
	b.env = projects + "/environments/" + b.environment.String()
	b.accepted(t, b.planned(t, b.orgPath+"/servers/plan", map[string]any{"name": "binding-node", "baseGeneration": 0,
		"spec": map[string]any{"roles": []string{"workload"}, "network": map[string]any{"provider": "byo"}}}))
	b.server, _ = b.listed(t, b.orgPath+"/servers", "binding-node")
	b.exec(t, `INSERT INTO codename.agents(org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,enrollment_generation,trust_generation,approved_at)
SELECT org_id,$3,id,'{workload}',sha256('binding-node'),decode(repeat('02',32),'hex'),1,1,now() FROM codename.targets WHERE org_id=$1 AND server_id=$2`,
		b.org.String(), b.server.String(), newFixtureID(t).String())
	b.applySpec(t, declaration("PlacementGroup", "binding-group", map[string]any{
		"runtime": "docker", "targetRefs": []map[string]string{{"kind": "Server", "uid": b.server.String()}}}))
	b.group, _ = b.listed(t, b.orgPath+"/placement-groups", "binding-group")
	b.registry = b.registerRegistry(t, "binding", "binding/app")
}

func (b *imageBinding) application(t *testing.T, name string) (work.ID, int64) {
	t.Helper()
	return b.listed(t, b.env+"/applications", name)
}

// requireBinding checks the columns the spec apply wrote: the matched account, and no source connection.
func (b *imageBinding) requireBinding(t *testing.T, app, registry work.ID) {
	t.Helper()
	b.requireColumns(t, app, registry.String(), "")
}

// requireColumns checks the registry account and source connection an application row names, empty for none.
func (b *imageBinding) requireColumns(t *testing.T, app work.ID, registry, source string) {
	t.Helper()
	var bound, connected string
	require(t, b.admin.QueryRow(b.ctx, `SELECT coalesce(registry_id::text,''), coalesce(source_id::text,'')
FROM codename.applications WHERE org_id=$1 AND id=$2`, b.org.String(), app.String()).Scan(&bound, &connected))
	if bound != registry || connected != source {
		t.Fatalf("application %s names registry %q and source %q, want %q and %q", app, bound, connected, registry, source)
	}
}

// refused sends a request the server must refuse before it records a plan. It returns the problem without the
// fields that name the request.
func (b *imageBinding) refused(t *testing.T, path string, body any, status int, code string, fields ...string) map[string]any {
	t.Helper()
	before := b.planRows(t)
	result := b.send(b.ctx, false, "POST", path, b.bearer, body, map[string]string{"Idempotency-Key": rand.Text()})
	require(t, result.err)
	var problem struct {
		Code   string
		Errors []server.FieldIssue
	}
	var shape map[string]any
	require(t, json.Unmarshal(result.body, &problem))
	require(t, json.Unmarshal(result.body, &shape))
	issues := make([]string, 0, len(problem.Errors))
	for _, issue := range problem.Errors {
		issues = append(issues, issue.Code+" "+issue.Path)
	}
	want := make([]string, 0, len(fields))
	for _, field := range fields {
		want = append(want, code+" "+field)
	}
	if result.status != status || problem.Code != code || !slices.Equal(issues, want) {
		t.Fatalf("POST %s: HTTP %d %s at %v, want %d %s at %v", path, result.status, problem.Code, issues, status, code, want)
	}
	if after := b.planRows(t); after != before {
		t.Fatalf("POST %s changed change_plans, idempotency_keys and plan_index rows from %v to %v", path, before, after)
	}
	delete(shape, "requestId")
	delete(shape, "instance")
	return shape
}

// conflicted applies a plan the server must refuse at apply time.
func (b *imageBinding) conflicted(t *testing.T, plan server.ChangePlan, code string) server.Problem {
	t.Helper()
	var problem server.Problem
	headers := map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}
	if stepUpRequired(plan) {
		headers["Codename-Step-Up"] = b.applyStepUp(t, plan)
	}
	b.callHeaders(t, false, "POST", "/api/v1/change-plans/"+work.ID(plan.Metadata.Uid).String()+"/apply", b.bearer, map[string]any{},
		headers, 409, &problem)
	if problem.Code != code {
		t.Fatalf("applying plan %s failed with %s, want %s", work.ID(plan.Metadata.Uid), problem.Code, code)
	}
	return problem
}

// requireAbsent checks that no application of the name exists in the organization.
func (b *imageBinding) requireAbsent(t *testing.T, name string) {
	t.Helper()
	var count int
	require(t, b.admin.QueryRow(b.ctx, "SELECT count(*) FROM codename.applications WHERE org_id=$1 AND name=$2", b.org.String(), name).Scan(&count))
	if count != 0 {
		t.Fatalf("application %q exists after its plan was refused", name)
	}
}

func (b *imageBinding) checkDeployment(t *testing.T) {
	image := bindingImage + ":v1"
	b.applySpec(t, imageApplication("web", image, b.group))
	app, generation := b.application(t, "web")
	b.requireBinding(t, app, b.registry)
	digest := work.Digest{1}
	path := b.env + "/applications/" + app.String()
	submitted := b.accepted(t, b.planned(t, path+"/artifacts/plan", map[string]any{
		"digest": "sha256:" + digest.String(), "registryRef": b.registry.String(), "baseGeneration": generation}))
	if submitted.Status == nil || submitted.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatalf("the artifact submission ended as %+v", submitted.Status)
	}
	plan := b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": generation, "oci": map[string]any{"digest": "sha256:" + digest.String()}})
	operation := b.accepted(t, plan)
	if operation.Spec.Type != "planAppDeploy" || operation.Spec.SubjectRef.Uid != server.UID(app) ||
		operation.Status == nil || operation.Status.Phase != server.OperationPhaseQueued {
		t.Fatalf("the deployment was accepted as %+v", operation)
	}
	b.requireAcceptedDeployment(t, work.ID(operation.Metadata.Uid))
	revision := b.supplyRevision(t, work.ID(operation.Metadata.Uid), app, digest)
	b.requireImmutableSpec(t, revision, app, image)
	b.web, b.revision = app, revision
	_, generation = b.application(t, "web")
	b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": generation, "revisionRef": revision.String()})
	finishFixtureRelease(t, b.ctx, b.admin, b.org, work.ID(operation.Metadata.Uid), model.OperationSucceeded)
}

// requireAcceptedDeployment checks that the apply left the operation queued under the plan it approved, with the
// approver's authorization evidence, the reviewed stages of an image deployment and its first step announced.
// The worker writes a step's row when it claims the step.
func (b *imageBinding) requireAcceptedDeployment(t *testing.T, operation work.ID) {
	t.Helper()
	var phase, planPhase, stages string
	var authorizations, notices int
	require(t, b.admin.QueryRow(b.ctx, `SELECT o.phase::text, p.phase::text,
  (SELECT jsonb_agg(step->'Stage') FROM jsonb_array_elements(p.sanitized_diff->0->'Review'->'Steps') step)::text,
  (SELECT count(*) FROM codename.operation_authorizations a WHERE (a.org_id,a.operation_id)=(o.org_id,o.id)
     AND a.plan_digest=o.plan_digest AND a.policy_generation=o.policy_generation AND a.authorized_by=o.actor_id),
  (SELECT count(*) FROM codename.outbox x WHERE (x.org_id,x.operation_id)=(o.org_id,o.id)
     AND x.event_kind='operation.step' AND x.payload->>'step_no'='1')
FROM codename.operations o JOIN codename.change_plans p ON (p.org_id,p.id,p.plan_digest)=(o.org_id,o.plan_id,o.plan_digest)
WHERE o.org_id=$1 AND o.id=$2 AND o.action='planAppDeploy'`, b.org.String(), operation.String()).
		Scan(&phase, &planPhase, &stages, &authorizations, &notices))
	if phase != "Queued" || planPhase != "Applied" || authorizations != 1 || notices != 1 ||
		stages != `["Resolve", "Publish", "Prepare", "Verify", "Shift", "Drain"]` {
		t.Fatalf("deployment %s is %s under a plan %s of stages %s with %d authorizations and %d first step notices",
			operation, phase, planPhase, stages, authorizations, notices)
	}
}

// supplyRevision drives the approved deployment through the intake the way the registry worker does: it loads the
// job, signs the image it verified, and finalizes the revision the release runs.
func (b *imageBinding) supplyRevision(t *testing.T, operation, app work.ID, digest work.Digest) work.ID {
	t.Helper()
	// Issuance opens when the signer has verified the control plane history, which no REST call does.
	b.exec(t, "UPDATE codename.installations SET issuance_locked=false WHERE id=$1", b.installation.String())
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	intake, err := b.store.NewSupplyIntake(b.installation, actor, id.Random{}, attestation.OCIKeys(
		func(work.ID, work.ID, work.Generation) (ed25519.PublicKey, bool) {
			return b.signer.Public().(ed25519.PublicKey), true
		}))
	require(t, err)
	ref := ports.SupplyWorkRef{Organization: b.org, Operation: model.OperationID(operation), TrustGeneration: 1}
	job, err := intake.Load(b.ctx, ref)
	require(t, err)
	if job == nil || job.Ready || job.Application != app || job.Source.Registry != b.registry || job.Source.Image != digest ||
		job.Source.Git != nil {
		t.Fatalf("the approved deployment loads as %+v", job)
	}
	proof := ports.OCIApproval{Platforms: []string{"linux/amd64"}}
	message, err := attestation.OCIApprovalMessage(*job, proof.Platforms)
	require(t, err)
	proof.Signature = ed25519.Sign(b.signer, message)
	revision, err := intake.Finalize(b.ctx, ports.SupplyResult{Ref: ref, OCI: &proof})
	require(t, err)
	return revision
}

// requireImmutableSpec pins what a revision of a REST application records: the stored declaration itself, so the
// image, services and ports keep the keys of the REST spec and there are no flattened port or repository keys.
func (b *imageBinding) requireImmutableSpec(t *testing.T, revision, app work.ID, image string) {
	t.Helper()
	var stored []byte
	var declared bool
	require(t, b.admin.QueryRow(b.ctx, `SELECT r.immutable_spec::text, r.immutable_spec = a.spec
FROM codename.revisions r JOIN codename.applications a ON (a.org_id,a.id)=(r.org_id,r.application_id)
WHERE r.org_id=$1 AND r.id=$2 AND r.application_id=$3`, b.org.String(), revision.String(), app.String()).Scan(&stored, &declared))
	t.Logf("revision immutable_spec: %s", stored)
	var spec struct {
		Source struct {
			Image string `json:"image"`
		} `json:"source"`
		Services map[string]struct {
			Type, Availability string
			Ports              []server.ServicePort `json:"ports"`
		} `json:"services"`
		Placements []server.Placement `json:"placements"`
		Port       json.RawMessage    `json:"port"`
		Repository json.RawMessage    `json:"repository"`
	}
	require(t, json.Unmarshal(stored, &spec))
	web := spec.Services["web"]
	if !declared || spec.Source.Image != image || len(spec.Services) != 1 || web.Type != "web" ||
		!slices.Equal(web.Ports, []server.ServicePort{{Name: "http", Port: 8080, Protocol: "http"}}) ||
		len(spec.Placements) != 1 || spec.Placements[0].GroupRef != server.UID(b.group) || spec.Placements[0].Service != "web" ||
		spec.Port != nil || spec.Repository != nil {
		t.Fatalf("revision %s records %s", revision, stored)
	}
}

// checkUnmatchedImages refuses, at the image field and before any plan exists, an image that no account of the
// organization matches exactly and an image that is not in the canonical form.
func (b *imageBinding) checkUnmatchedImages(t *testing.T) {
	const field = "/documents/0/spec/source/image"
	for _, image := range []string{
		"registry.example.test/missing/app:v1", "registry.example.test/binding", "registry.example.test/binding/app/web",
		"docker.io/library/nginx", "nginx", "nginx:latest", "library/nginx",
		"https://registry.example.test/binding/app", "REGISTRY.example.test/binding/app", "registry.example.test:443/binding/app",
		"user@registry.example.test/binding/app", "registry.example.test/binding/app/", "registry.example.test//binding/app",
		bindingImage + ":", " " + bindingImage, bindingImage + "@sha256:1",
	} {
		b.refused(t, b.env+"/spec/plan", newApplication("refused", image, b.group), 422, "E-REQ-006", field)
	}
	bundle := map[string]any{"baseGenerations": map[string]int{"Application/refused": 0}, "bundle": map[string]any{
		"documents": []any{imageApplication("refused", "registry.example.test/missing/app:v1", b.group)}, "requiredSecretKeys": []string{}}}
	b.refused(t, b.env+"/imports/bundle/plan", bundle, 422, "E-REQ-006", "/bundle"+field)
	b.requireAbsent(t, "refused")
}

// checkOtherOrganization answers an image that only another organization's account matches as it answers an image
// that no account matches.
func (b *imageBinding) checkOtherOrganization(t *testing.T) {
	otherRegistry := newFixtureID(t)
	b.exec(t, "INSERT INTO codename.registry_accounts(org_id,id,name,origin,repository) VALUES ($1,$2,'elsewhere',$3,'elsewhere/app')",
		b.other.String(), otherRegistry.String(), bindingOrigin)
	const field = "/documents/0/spec/source/image"
	elsewhere := b.refused(t, b.env+"/spec/plan", newApplication("hidden", "registry.example.test/elsewhere/app:v1", b.group), 422, "E-REQ-006", field)
	nowhere := b.refused(t, b.env+"/spec/plan", newApplication("hidden", "registry.example.test/nowhere/app:v1", b.group), 422, "E-REQ-006", field)
	if !reflect.DeepEqual(elsewhere, nowhere) {
		t.Fatalf("an account of another organization changes the refusal from %v to %v", nowhere, elsewhere)
	}
	_, generation := b.application(t, "web")
	path := b.env + "/applications/" + b.web.String() + "/releases/plan"
	refused := func(registry work.ID) map[string]any {
		return b.refused(t, path, map[string]any{"baseGeneration": generation, "oci": map[string]any{
			"digest": "sha256:" + work.Digest{1}.String(), "registryRef": registry.String(),
		}}, 422, "E-REQ-006")
	}
	if foreign, missing := refused(otherRegistry), refused(newFixtureID(t)); !reflect.DeepEqual(foreign, missing) {
		t.Fatalf("the foreign registry response differs from the missing registry response")
	}
}

// checkPinnedDigest keeps the binding when only the tag or the digest changes. Once the image pins a digest, a
// deployment plan must deploy that digest, whether it names an image or a recorded revision.
func (b *imageBinding) checkPinnedDigest(t *testing.T) {
	pinned := "sha256:" + work.Digest{2}.String()
	for _, image := range []string{bindingImage + ":v2", bindingImage + "@" + pinned, bindingImage + ":v2@" + pinned} {
		b.applySpec(t, imageApplication("web", image, b.group))
		b.requireBinding(t, b.web, b.registry)
	}
	_, generation := b.application(t, "web")
	path := b.env + "/applications/" + b.web.String() + "/releases/plan"
	b.refused(t, path, map[string]any{"baseGeneration": generation, "oci": map[string]any{"digest": "sha256:" + work.Digest{1}.String()}}, 422, "E-REQ-006")
	b.refused(t, path, map[string]any{"baseGeneration": generation, "revisionRef": b.revision.String()}, 422, "E-REQ-006")
	b.planned(t, path, map[string]any{"baseGeneration": generation, "oci": map[string]any{"digest": pinned}})
}

// checkRebinding moves the application to another account. The submission of the previous account no longer
// deploys, while rolling back to the revision recorded under it still does.
func (b *imageBinding) checkRebinding(t *testing.T) {
	next := b.registerRegistry(t, "binding-next", "binding/next")
	b.applySpec(t, imageApplication("web", "registry.example.test/binding/next:v1", b.group))
	b.requireBinding(t, b.web, next)
	_, generation := b.application(t, "web")
	path := b.env + "/applications/" + b.web.String()
	submitted := "sha256:" + work.Digest{1}.String()
	b.refused(t, path+"/artifacts/plan", map[string]any{"digest": submitted, "registryRef": b.registry.String(), "baseGeneration": generation},
		404, "E-RES-001")
	b.refused(t, path+"/releases/plan", map[string]any{"baseGeneration": generation,
		"oci": map[string]any{"digest": submitted, "registryRef": b.registry.String()}}, 422, "E-REQ-006")
	b.refused(t, path+"/releases/plan", map[string]any{"baseGeneration": generation,
		"revisionRef": b.revision.String()}, 422, "E-REQ-006")
	// A placement records its healthy revision when the worker sees the rollout converge, which no REST call does.
	var placement work.ID
	require(t, b.admin.QueryRow(b.ctx, `INSERT INTO codename.release_placement_states
  (org_id,project_id,environment_id,application_id,placement_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,id,$3 FROM codename.placements WHERE org_id=$1 AND application_id=$2 AND name='default'
RETURNING placement_id::text`, b.org.String(), b.web.String(), b.revision.String()).Scan((*stringID)(&placement)))
	pending := b.accepted(t, b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": generation,
		"oci": map[string]any{"digest": "sha256:" + work.Digest{2}.String()}}))
	plan := b.planned(t, path+"/releases/rollback/plan", map[string]any{"baseGeneration": generation, "placementRef": placement.String()})
	problem := b.conflicted(t, plan, "E-RES-002")
	if problem.OperationRef == nil || *problem.OperationRef != pending.Metadata.Uid || problem.Remedies == nil ||
		len(*problem.Remedies) != 1 || (*problem.Remedies)[0].Action != "getOperation" ||
		(*problem.Remedies)[0].ResourceRef == nil || *(*problem.Remedies)[0].ResourceRef != pending.Metadata.Uid {
		t.Fatalf("the rollback conflict did not identify operation %s: %+v", pending.Metadata.Uid, problem)
	}
	otherDigest := b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": generation,
		"oci": map[string]any{"digest": "sha256:" + work.Digest{3}.String()}})
	b.conflicted(t, otherDigest, "E-RES-002")
	b.exec(t, "UPDATE codename.operations SET phase='Build' WHERE org_id=$1 AND id=$2", b.org, pending.Metadata.Uid)
	b.conflicted(t, b.planned(t, b.env+"/spec/plan", b.specRequest(t,
		imageApplication("web", "registry.example.test/binding/next:v2", b.group))), "E-RES-002")
	version := b.seedSupplyVersion(t, "APP_SERIALIZED_SECRET", "runtime")
	var secret work.ID
	require(t, b.admin.QueryRow(b.ctx, `SELECT secret_id::text FROM codename.secret_versions WHERE org_id=$1 AND id=$2`,
		b.org, version).Scan((*stringID)(&secret)))
	b.conflicted(t, b.planned(t, b.orgPath+"/secret-refs/"+secret.String()+"/bind/plan", server.SecretBindingPlan{
		ApplicationRef: server.UID(b.web), Service: "web", Key: "APP_SERIALIZED_SECRET", Delivery: "file", Version: 1,
		BaseGeneration: server.Generation(generation),
	}), "E-RES-002")
	b.exec(t, "UPDATE codename.operations SET phase='Held', reason='result-unknown' WHERE org_id=$1 AND id=$2", b.org, pending.Metadata.Uid)
	b.conflicted(t, plan, "E-RES-002")
	b.checkAdoptedAppAdmission(t, path, generation, placement, work.ID(pending.Metadata.Uid), secret, plan)
	b.exec(t, "UPDATE codename.operations SET reason=NULL, phase='PartiallyApplied', finished_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
		b.org, pending.Metadata.Uid)
	_, generation = b.application(t, "web")
	plan = b.planned(t, path+"/releases/rollback/plan", map[string]any{"baseGeneration": generation, "placementRef": placement.String()})
	otherDigest = b.planned(t, path+"/releases/plan", map[string]any{"baseGeneration": generation,
		"oci": map[string]any{"digest": "sha256:" + work.Digest{3}.String()}})
	// Finish the reviewed rollback even when another queued deployment had to be cancelled first.
	queued := b.accepted(t, otherDigest)
	b.conflicted(t, plan, "E-RES-002")
	queuedPath := "/api/v1/operations/" + queued.Metadata.Uid.String()
	b.accepted(t, b.planned(t, queuedPath+"/cancel/plan", server.BaseGeneration{BaseGeneration: 1}))
	var cancelled server.Operation
	b.call(t, false, "GET", queuedPath, b.bearer, nil, 200, &cancelled)
	if cancelled.Status == nil || cancelled.Status.Phase != server.OperationPhaseCancelled {
		t.Fatalf("queued deployment %s did not cancel", queued.Metadata.Uid)
	}
	_, generation = b.application(t, "web")
	plan = b.planned(t, path+"/releases/rollback/plan", map[string]any{"baseGeneration": generation, "placementRef": placement.String()})
	rollback := b.accepted(t, plan)
	var release server.Release
	b.call(t, false, "GET", path+"/releases/"+work.ID(rollback.Metadata.Uid).String(), b.bearer, nil, 200, &release)
	if work.ID(release.Spec.RevisionRef) != b.revision || len(release.Spec.PlacementRefs) != 1 || work.ID(release.Spec.PlacementRefs[0]) != placement {
		t.Fatalf("the rollback released %+v, want revision %s on placement %s", release.Spec, b.revision, placement)
	}
}

// checkAccountChangeBeforeApply refuses to apply a binding when the account changed or went away after the plan.
func (b *imageBinding) checkAccountChangeBeforeApply(t *testing.T) {
	b.registerRegistry(t, "binding-moved", "binding/moved")
	moved := b.planned(t, b.env+"/spec/plan", b.specRequest(t, imageApplication("moved", "registry.example.test/binding/moved:v1", b.group)))
	b.accepted(t, b.planned(t, b.orgPath+"/registries/plan", map[string]any{
		"name": "binding-moved", "origin": bindingOrigin, "repository": "binding/elsewhere", "baseGeneration": 1}))
	b.conflicted(t, moved, "E-PLAN-003")
	b.requireAbsent(t, "moved")
	removed := b.registerRegistry(t, "binding-removed", "binding/removed")
	plan := b.planned(t, b.env+"/spec/plan", b.specRequest(t, imageApplication("removed", "registry.example.test/binding/removed:v1", b.group)))
	// No REST call deletes a registry account.
	b.exec(t, "DELETE FROM codename.registry_accounts WHERE org_id=$1 AND id=$2", b.org.String(), removed.String())
	b.conflicted(t, plan, "E-PLAN-003")
	b.requireAbsent(t, "removed")
}

// checkBoundAccount refuses to move the repository of an account that an application is bound to or that holds
// submissions, and still takes a credential change.
func (b *imageBinding) checkBoundAccount(t *testing.T) {
	path := b.orgPath + "/registries/plan"
	for _, change := range []map[string]any{
		{"name": "binding-next", "origin": bindingOrigin, "repository": "binding/later"},
		{"name": "binding-next", "origin": "https://mirror.example.test", "repository": "binding/next"},
		{"name": "binding", "origin": bindingOrigin, "repository": "binding/later"},
	} {
		change["baseGeneration"] = 1
		b.refused(t, path, change, 409, "E-RES-002")
	}
	pull := b.seedSupplyVersion(t, "BINDING_PULL", "registry-pull")
	b.accepted(t, b.planned(t, path, map[string]any{
		"name": "binding-next", "origin": bindingOrigin, "repository": "binding/next", "pullCredentialRef": pull.String(), "baseGeneration": 1}))
}

// checkUnboundApplication binds an application written before the binding when its unchanged spec is applied
// again, and clears the source connection an image application does not use.
func (b *imageBinding) checkUnboundApplication(t *testing.T) {
	image := bindingImage + ":unbound"
	b.applySpec(t, imageApplication("unbound", image, b.group))
	app, _ := b.application(t, "unbound")
	source := b.sourceConnection(t)
	b.exec(t, "UPDATE codename.applications SET registry_id=NULL, source_id=$3 WHERE org_id=$1 AND id=$2", b.org.String(), app.String(), source.String())
	_, generation := b.application(t, "unbound")
	artifacts := b.env + "/applications/" + app.String() + "/artifacts/plan"
	// The fixture registry answers for the first two digests only.
	submission := map[string]any{"digest": "sha256:" + work.Digest{2}.String(), "registryRef": b.registry.String(), "baseGeneration": generation}
	b.refused(t, artifacts, submission, 404, "E-RES-001")
	path := b.env + "/applications/" + app.String() + "/releases/plan"
	b.refused(t, path, map[string]any{"baseGeneration": generation,
		"oci": map[string]any{"digest": submission["digest"]}}, 422, "E-REQ-006")
	b.refused(t, path, map[string]any{"baseGeneration": generation,
		"revisionRef": newFixtureID(t).String()}, 422, "E-REQ-006")
	b.applySpec(t, imageApplication("unbound", image, b.group))
	b.requireBinding(t, app, b.registry)
	_, submission["baseGeneration"] = b.application(t, "unbound")
	b.accepted(t, b.planned(t, artifacts, submission))
}

// sourceConnection registers a GitHub source connection, whose key and webhook secrets are written directly as the
// supply tests write them.
func (b *imageBinding) sourceConnection(t *testing.T) work.ID {
	t.Helper()
	key, hook := b.seedSupplyVersion(t, "BINDING_GITHUB_KEY", "source-key"), b.seedSupplyVersion(t, "BINDING_GITHUB_HOOK", "webhook")
	b.accepted(t, b.planned(t, b.orgPath+"/sources/github/plan", server.GitHubSourcePlan{Name: "binding-github", AppId: "1",
		InstallationId: "2", RepositoryId: "4", ApprovedBranch: "main", PrivateKeyRef: server.UID(key), WebhookSecretRef: server.UID(hook)}))
	source, _ := b.listed(t, b.orgPath+"/sources", "binding-github")
	return source
}
