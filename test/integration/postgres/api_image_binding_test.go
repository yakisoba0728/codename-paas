//go:build integration

package postgres_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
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
	env                                           string
}

// TestPostgresImageBindingREST walks an image application from its declaration to an accepted deployment
// with REST calls only. The one row written directly is the node's enrolled agent, which a node creates over
// the gateway and no REST call can.
func TestPostgresImageBindingREST(t *testing.T) {
	ctx, admin, dsns := migratedSupplyDatabase(t)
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
}

func (b *imageBinding) planned(t *testing.T, path string, body any) server.ChangePlan {
	t.Helper()
	var plan server.ChangePlan
	b.callHeaders(t, false, "POST", path, b.bearer, body, map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	return plan
}

func (b *imageBinding) accepted(t *testing.T, plan server.ChangePlan) server.Operation {
	t.Helper()
	return b.applied(t, plan, "")
}

// applied applies the plan as its author, with an action proof when the server demands fresh MFA for it.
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
	return declaration("Application", name, map[string]any{
		"source": map[string]any{"image": image},
		"services": map[string]any{"web": map[string]any{"type": "web", "availability": "replicated",
			"ports": []map[string]any{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": group.String(), "replicas": 1}},
	})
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
	b.accepted(t, b.planned(t, b.orgPath+"/projects/plan", map[string]any{"name": "binding", "baseGeneration": 0}))
	b.project, _ = b.listed(t, b.orgPath+"/projects", "binding")
	projects := b.orgPath + "/projects/" + b.project.String()
	unprotected := b.planned(t, projects+"/environments/plan", map[string]any{"name": "live", "baseGeneration": 0, "protected": false})
	b.applied(t, unprotected, b.applyStepUp(t, unprotected))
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
	var bound, source *string
	require(t, b.admin.QueryRow(b.ctx, "SELECT registry_id::text, source_id::text FROM codename.applications WHERE org_id=$1 AND id=$2",
		b.org.String(), app.String()).Scan(&bound, &source))
	if bound == nil || *bound != registry.String() || source != nil {
		t.Fatalf("the application is bound to registry %v and source %v, want %s and none", bound, source, registry)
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
