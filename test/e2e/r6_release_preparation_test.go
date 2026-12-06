//go:build linux && integration

package e2e

import (
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

const r6Intake = "/run/codename/r6-supply/intake.sock"

type r6Installation struct {
	*fullStack
	peers                                     *r6Lab
	orgPath, environment                      string
	source, registry, keyVersion, hookVersion work.ID
	pool, group                               work.ID
	workload, builder                         *stackNode
	webhookKey                                string
}

func startR6Installation(t *testing.T, release bool) *r6Installation {
	t.Helper()
	return startR6Profile(t, release, "standard")
}

func startR6Profile(t *testing.T, release bool, isolation string) *r6Installation {
	t.Helper()
	r := &r6Installation{}
	r.fullStack = startStackProfile(t, isolation, func(s *fullStack) {
		r.peers = startR6PeersWithPull(s.ctx, s.lab, release)
		if release {
			r.peers.startBuilder(s.ctx, true)
			s.docker("exec", r.peers.builderContainer, "/usr/local/bin/docker", "--host=unix://"+r.peers.builderSocket,
				"container", "run", "--rm", "-i", "--pull=never", "--network=host", "--cap-drop=ALL", "--cap-add=NET_ADMIN",
				"--security-opt=no-new-privileges", "--read-only", "--pids-limit=16", "--entrypoint=/usr/sbin/iptables",
				buildkit.NetworkImage, "-w", "-S")
		}
		dir := filepath.Join(s.dir, "run", "r6-supply")
		require(t, os.Mkdir(dir, 0o750))
		require(t, os.Chmod(dir, os.ModeSetgid|0o750))
		s.apiEnv["CODENAME_SUPPLY_INTAKE"] = "1"
		s.apiEnv["CODENAME_GITHUB_INTAKE_SOCKET"] = r6Intake
		s.apiEnv["CODENAME_GITHUB_WORKER_UID"] = strconv.Itoa(workerUID)
		s.roleOptions = map[string][]string{"api": {"-v", dir + ":" + filepath.Dir(r6Intake)}}
	})
	r.orgPath = "/api/v1/organizations/" + r.org
	return r
}

func (s *fullStack) planApply(t *testing.T, path string, body any) server.Operation {
	t.Helper()
	reply := s.api.call(t, http.MethodPost, path, s.owner.session, body, idempotent())
	var approved server.ChangePlan
	decode(t, reply, http.StatusCreated, "plan", &approved)
	headers := idempotent()
	headers["If-Match"] = reply.etag
	if approved.Status != nil && slices.ContainsFunc(approved.Status.Conditions, func(c server.Condition) bool {
		return c.Type == "ApplyStepUpRequired" && c.Status == "True"
	}) {
		digest, err := requestproof.ApplyDigest(approved.Status.Digest, "")
		require(t, err)
		challenge := map[string]any{"operation": "applyChangePlan", "orgRef": s.org,
			"targetRef": approved.Spec.SubjectRef.Uid, "requestDigest": "sha256:" + digest.String()}
		if approved.Metadata.Project != nil {
			challenge["projectRef"] = approved.Metadata.Project
		}
		if approved.Metadata.Environment != nil {
			challenge["environmentRef"] = approved.Metadata.Environment
		}
		headers["Codename-Step-Up"] = s.provePlanApply(t, challenge)
	}
	var operation server.Operation
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/change-plans/"+work.ID(approved.Metadata.Uid).String()+"/apply",
		s.owner.session, map[string]any{}, headers), http.StatusAccepted, "apply", &operation)
	return operation
}

func (s *fullStack) provePlanApply(t *testing.T, challenge map[string]any) string {
	t.Helper()
	code := s.owner.totp.code(t)
	var issued server.StepUpChallenge
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/step-up/challenge", s.owner.session, challenge, nil),
		http.StatusOK, "apply challenge", &issued)
	var proof server.StepUpProofIssued
	body := map[string]string{"challengeId": work.ID(issued.ChallengeId).String(), "totp": code}
	decode(t, s.api.call(t, http.MethodPost, "/api/v1/auth/step-up/verify", s.owner.session, body, nil),
		http.StatusOK, "apply proof", &proof)
	s.canary("apply proof", []byte(proof.Proof))
	return proof.Proof
}

func (r *r6Installation) storeSecret(t *testing.T, key, purpose string, raw []byte) work.ID {
	t.Helper()
	r.canary(purpose, raw)
	before := r.planApply(t, r.orgPath+"/secret-refs/value/plan", map[string]any{
		"key": key, "purpose": purpose, "value": string(raw), "baseGeneration": 0,
	})
	// The API uses the applied secret plan's UID for the version it creates.
	if before.Spec.PlanRef == nil || before.Status == nil || before.Status.Phase != server.OperationPhaseSucceeded {
		t.Fatal("the secret plan did not commit its version")
	}
	return work.ID(*before.Spec.PlanRef)
}

func (r *r6Installation) registerGit(t *testing.T) {
	t.Helper()
	push := r.storeSecret(t, "R6_REGISTRY_PUSH", "registry-push", []byte(r6RegistryUser+":"+r.peers.registryPassword))
	r.registerGitSource(t)
	r.planApply(t, r.orgPath+"/registries/plan", map[string]any{
		"name": "r6-registry", "baseGeneration": 0, "origin": r.peers.registryOrigin(), "repository": r6RegistryRepo,
		"pushCredentialRef": push,
	})
	r.registry = r.supplyUID(t, r.orgPath+"/registries", "r6-registry")
}

func (r *r6Installation) registerGitSource(t *testing.T) {
	t.Helper()
	appKey, err := os.ReadFile(r.peers.appKeyFile)
	require(t, err)
	defer clear(appKey)
	r.keyVersion = r.storeSecret(t, "R6_GITHUB_KEY", "source-key", appKey)
	r.webhookKey = newWorkID(t).String()
	r.hookVersion = r.storeSecret(t, "R6_GITHUB_HOOK", "webhook", []byte(r.webhookKey))
	r.setGitSourceBranch(t, "main", 0)
	r.source = r.supplyUID(t, r.orgPath+"/sources", "r6-source")
}

func (r *r6Installation) setGitSourceBranch(t *testing.T, branch string, generation int) {
	t.Helper()
	r.planApply(t, r.orgPath+"/sources/github/plan", server.GitHubSourcePlan{
		Name: "r6-source", BaseGeneration: generation, AppId: r6App, InstallationId: strconv.Itoa(r6Install),
		RepositoryId: strconv.Itoa(r6Repository), ApprovedBranch: branch,
		PrivateKeyRef: server.UID(r.keyVersion), WebhookSecretRef: server.UID(r.hookVersion),
	})
}

func (r *r6Installation) enableGitWorker(t *testing.T, webhook bool) {
	t.Helper()
	r.startGitWorker(t, webhook)
	r.wait("the approved GitHub branch head", "worker", func() bool {
		var commit string
		err := r.admin.QueryRow(r.ctx, "SELECT head_sha FROM codename.trigger_observation_heads WHERE org_id=$1 AND source_id=$2 AND source_ref='refs/heads/main'",
			r.org, r.source).Scan(&commit)
		return err == nil && commit == r6Commit
	})
}

func (r *r6Installation) startGitWorker(t *testing.T, webhook bool) {
	t.Helper()
	appKey, err := os.ReadFile(r.peers.appKeyFile)
	require(t, err)
	defer clear(appKey)

	r.stopRole("worker")
	r.own(os.Geteuid(), "worker")
	require(t, os.Remove(filepath.Join(r.dir, "worker", "server.json")))
	r.write("worker/github-app.pem", appKey, 0o400)
	require(t, os.Remove(r.peers.appKeyFile))
	github := map[string]any{
		"AppID": r6App, "Organization": r.org, "PrivateKeyVersion": r.keyVersion,
		"PrivateKeyFile": "/etc/codename/worker/github-app.pem", "Intake": endpoint{r6Intake, os.Geteuid()},
	}
	mounts := []string{"-v", filepath.Join(r.dir, "run", "r6-supply") + ":" + filepath.Dir(r6Intake) + ":ro"}
	if webhook {
		mounts = r.configureWebhookWorker(t, github, mounts)
	}
	r.startWorkerWith(map[string]any{"GitHub": github}, mounts)
}

func (s *fullStack) supplyUID(t *testing.T, path, name string) work.ID {
	t.Helper()
	var page struct {
		Items []struct {
			Name string
			UID  work.ID
		}
	}
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "supply list", &page)
	for _, item := range page.Items {
		if item.Name == name {
			return item.UID
		}
	}
	t.Fatalf("resource %q is missing from %s", name, path)
	return work.ID{}
}

func (r *r6Installation) configureDeployment(t *testing.T, release bool) {
	t.Helper()
	r.planApply(t, r.orgPath+"/projects/plan", map[string]any{"name": "r6-project", "baseGeneration": 0})
	project := r.namedUID(t, r.orgPath+"/projects", "r6-project")
	projectPath := r.orgPath + "/projects/" + project.String()
	r.planApply(t, projectPath+"/environments/plan", map[string]any{"name": "r6-env", "baseGeneration": 0, "protected": true})
	env := r.namedUID(t, projectPath+"/environments", "r6-env")
	r.environment = projectPath + "/environments/" + env.String()

	var builderID work.ID
	if release {
		r.builder = r.registerNode(t, "r6-builder", testkit.DinDNode{}, "builder")
		builderID = r.builder.server
	} else {
		builder := newServerPlan("r6-builder")
		spec := maps.Clone(builder["spec"].(map[string]any))
		spec["roles"] = []string{"builder"}
		builder["spec"] = spec
		r.planApply(t, r.orgPath+"/servers/plan", builder)
		builderID = r.namedUID(t, r.orgPath+"/servers", "r6-builder")
	}
	r.planApply(t, r.orgPath+"/build-pools/plan", map[string]any{"name": "r6-pool", "baseGeneration": 0,
		"spec": map[string]any{"serverRefs": []work.ID{builderID}, "architecture": runtime.GOARCH, "maxConcurrent": 1}})
	r.pool = r.namedUID(t, r.orgPath+"/build-pools", "r6-pool")
	daemon := r.daemons()[0]
	if release {
		r.connectR6Registry(t, daemon)
	}
	r.workload = r.enrollNode(t, "r6-workload", daemon)
	group := groupPlan("r6-group", r.workload.server.String())
	r.applyDeclaration(t, r.environment, "PlacementGroup", "r6-group", group["spec"])
	r.group = r.namedUID(t, r.orgPath+"/placement-groups", "r6-group")
}

func (s *fullStack) namedUID(t *testing.T, path, name string) work.ID {
	t.Helper()
	for _, item := range s.listed(t, path) {
		if item.Metadata.Name == name {
			return parseID(t, item.Metadata.UID)
		}
	}
	t.Fatalf("resource %q is missing from %s", name, path)
	return work.ID{}
}

func (r *r6Installation) declareGitApp(t *testing.T, name, claim string) work.ID {
	t.Helper()
	r.applyDeclaration(t, r.environment, "Application", name, map[string]any{
		"source": map[string]any{"git": map[string]any{"url": claim, "ref": "main", "sourceRef": r.source}},
		"build":  map[string]any{"strategy": "dockerfile", "registryRef": r.registry},
		"services": map[string]any{"web": map[string]any{"type": "web", "availability": "replicated",
			"ports": []map[string]any{{"name": "http", "port": 8080, "protocol": "http"}}}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": r.group, "replicas": 1}},
	})
	return r.namedUID(t, r.environment+"/applications", name)
}

func (s *fullStack) applyDeclaration(t *testing.T, environment, kind, name string, spec any) {
	t.Helper()
	s.applyDeclarationGeneration(t, environment, kind, name, spec, 0)
}

func (s *fullStack) applyDeclarationGeneration(t *testing.T, environment, kind, name string, spec any, generation server.Generation) {
	t.Helper()
	document := map[string]any{
		"kind": kind, "apiVersion": "codename.example/v1alpha1", "metadata": map[string]string{"name": name}, "spec": spec,
	}
	s.planApply(t, environment+"/spec/plan", map[string]any{
		"documents": []any{document}, "baseGenerations": map[string]server.Generation{kind + "/" + name: generation},
	})
}

// TestR6ReleasePreparation verifies the released control plane through Git deployment planning.
func TestR6ReleasePreparation(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 to prepare the R6 release installation")
	}
	r := startR6Installation(t, false)
	r.registerGit(t)
	r.configureDeployment(t, false)
	app := r.declareGitApp(t, "r6-app", "https://github.com/"+r6Repo)
	r.enableGitWorker(t, false)
	r.plan(t, r.environment+"/applications/"+app.String()+"/releases/plan", map[string]any{
		"baseGeneration": 1, "git": map[string]any{"sourceSha": r6Commit, "buildPoolRef": r.pool},
	})
	t.Log("the shipped API planned a Git release from the branch head the worker observed and the node answered its first checkpoint")
	if leaks := r.leakedCanaries(t); len(leaks) != 0 {
		t.Fatalf("credential appears on %v", leaks)
	}
}

func (s *fullStack) applyRuntimeAIPlan(reply apiReply, plan server.ChangePlan, token string) server.Operation {
	s.t.Helper()
	headers := idempotent()
	headers["If-Match"] = reply.etag
	var operation server.Operation
	decode(s.t, s.api.call(s.t, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply",
		token, server.ApplyInput{}, headers), http.StatusAccepted, "apply the approved AI deployment", &operation)
	return operation
}

func (s *fullStack) approveRuntimeAIPlan(orgPath, project, environment string, plan server.ChangePlan, etag string) {
	s.t.Helper()
	var page server.ApprovalPage
	decode(s.t, s.api.call(s.t, http.MethodGet, orgPath+"/approvals", s.owner.session, nil, nil),
		http.StatusOK, "list approvals", &page)
	for _, item := range page.Items {
		if item.Spec.PlanRef != plan.Metadata.Uid {
			continue
		}
		approval := item.Metadata.Uid.String()
		intent := map[string]string{"operation": "approveApproval", "orgRef": s.org, "targetRef": approval,
			"requestDigest": plan.Status.Digest}
		if environment != "" {
			intent["projectRef"], intent["environmentRef"] = project, environment
		}
		proof := s.prove(intent)
		headers := idempotentWith(proof)
		headers["If-Match"] = etag
		decode(s.t, s.api.call(s.t, http.MethodPost, orgPath+"/approvals/"+approval+"/approve", s.owner.session,
			server.ApprovalDecision{}, headers), http.StatusOK, "approve the AI deployment", &item)
		if item.Status == nil || item.Status.Phase != "Approved" {
			s.t.Fatalf("the human did not approve the AI deployment: %+v", item.Status)
		}
		return
	}
	s.t.Fatalf("approval for plan %s is missing", plan.Metadata.Uid)
}
