//go:build linux && integration

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/moby/moby/client"
)

func (r *r6Installation) checkBuilderAdvisories(t *testing.T, application, operation work.ID) {
	t.Helper()
	own := caller{"owner", r.owner.session, r.api}
	appPath := r.environment + "/applications/" + application.String()
	releasePlan := appPath + "/releases/plan"
	var deployed server.Application
	decode(t, own.get(t, "read Git deployment", appPath), http.StatusOK, "deployed Git application", &deployed)
	check := func(t *testing.T, id string, assertion func(*testing.T)) {
		t.Helper()
		t.Run(id, func(t *testing.T) {
			t.Run("v0.1 런타임", func(t *testing.T) {
				issued := r.issuance(t)
				runtime := r.workload.engineState(t)
				assertion(t)
				reissued, current := r.issuance(t), r.workload.engineState(t)
				if !maps.Equal(issued, reissued) || !slices.Equal(runtime, current) {
					t.Fatal("the verification changed issuance or the deployed workload")
				}
				if t.Failed() {
					return
				}
				t.Log(dispatchLine(issued, reissued))
				t.Log(effectLine(runtime, current, fmt.Sprintf("발행 상태 %d개 및 워크로드 자원 %d개 불변", len(issued), len(runtime))))
			})
		})
	}
	t.Run("E2E-06", func(t *testing.T) {
		check(t, "GHSA-h67g-mpq5-6ph5", func(t *testing.T) {
			reply := own.plan(t, "unobserved commit", releasePlan, map[string]any{
				"baseGeneration": deployed.Metadata.Generation, "git": map[string]any{"sourceSha": strings.Repeat("a", 40), "buildPoolRef": r.pool},
			})
			refused(t, reply, http.StatusUnprocessableEntity, "E-RUN-002")
			t.Log("관측되지 않은 커밋의 배포 계획이 HTTP 422 E-RUN-002로 거부됨")
		})
		check(t, "GHSA-jxxj-gmpx-h5rj", func(t *testing.T) {
			ref := r.builderImageEvidence(t, application, operation)
			engine, err := r.workload.daemon.NewClient()
			require(t, err)
			t.Cleanup(func() { require(t, engine.Close()) })
			image, err := engine.ImageInspect(t.Context(), ref)
			require(t, err)
			if !slices.Contains(image.RepoDigests, ref) {
				t.Fatal("the workload daemon lacks the digest certified by the builder")
			}

			builder, err := client.New(client.WithHost("unix://" + r.peers.builderSocket))
			require(t, err)
			t.Cleanup(func() { require(t, builder.Close()) })
			images, err := builder.ImageList(t.Context(), client.ImageListOptions{All: true})
			require(t, err)
			for _, candidate := range images.Items {
				if slices.Contains(candidate.RepoDigests, ref) {
					t.Fatal("the private builder daemon acquired the released workload image")
				}
			}
			t.Log("서명 영수증의 승인 digest가 실행 노드에 있고 별도 빌더 저장소에는 없음")
		})
		check(t, "GHSA-98j8-6vjr-c3xw", func(t *testing.T) {
			raw := map[string]any{
				"apiVersion": "codename.example/v1alpha1", "kind": "Application", "metadata": map[string]string{"name": "r6-traversal"},
				"spec": map[string]any{
					"source": map[string]any{"git": map[string]any{"url": "https://github.com/" + r6Repo, "ref": "main",
						"sourceRef": r.source, "context": "../outside"}},
					"build":      map[string]any{"strategy": "dockerfile", "registryRef": r.registry},
					"services":   map[string]any{"web": map[string]any{"type": "web", "availability": "replicated"}},
					"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": r.group, "replicas": 1}},
				},
			}
			reply := own.plan(t, "release build with a context outside the checkout", r.environment+"/spec/plan",
				map[string]any{"documents": []any{raw}, "baseGenerations": map[string]int{"Application/r6-traversal": 0}})
			invalid(t, reply)
			var problem server.Problem
			decode(t, reply, http.StatusUnprocessableEntity, "build context problem", &problem)
			if problem.Errors == nil || len(*problem.Errors) != 1 || (*problem.Errors)[0].Code != "E-REQ-006" ||
				(*problem.Errors)[0].Path != "/documents/0/spec/source/git/context" {
				t.Fatal("the rejection did not identify the build context as its only invalid field")
			}
			t.Log("저장소 밖 빌드 컨텍스트를 포함한 배포 계획이 거부됨")
		})
		check(t, "GHSA-5cg9-38qj-8mc3", func(t *testing.T) {
			r.builderImageEvidence(t, application, operation)
			path := r.orgPath + "/registries/plan"
			body := map[string]any{"name": "r6-non-tls", "origin": "http://" + r.lab.host("registry"),
				"repository": r6RegistryRepo, "baseGeneration": 0}
			reply := own.plan(t, "non-TLS build registry", path, body)
			invalid(t, reply)
			var problem server.Problem
			decode(t, reply, http.StatusUnprocessableEntity, "registry origin problem", &problem)
			if problem.Errors == nil || len(*problem.Errors) != 1 || (*problem.Errors)[0].Code != "E-REQ-006" ||
				(*problem.Errors)[0].Path != "/origin" {
				t.Fatal("the rejection did not identify the registry origin as its only invalid field")
			}
			body["origin"] = "https://" + r.lab.host("registry")
			decode(t, own.plan(t, "the same registry with a TLS origin", path, body), http.StatusCreated,
				"accept the registry with only its origin corrected", nil)
			t.Log("실제 배포가 승인 레지스트리 digest에 결속됐으며 비TLS 레지스트리 계획은 거부됨")
		})
	})
	r.checkSupplyAdvisories(t, own, releasePlan, deployed.Metadata.Generation, check)

}

func (r *r6Installation) checkSupplyAdvisories(t *testing.T, owner caller, release string, generation server.Generation,
	check func(*testing.T, string, func(*testing.T)),
) {
	t.Helper()
	source := r.orgPath + "/sources/" + r.source.String()
	connect := r.orgPath + "/sources/github/plan"
	registries := r.orgPath + "/registries/plan"
	sourceInput := func(extra map[string]any) map[string]any {
		return with(map[string]any{"name": fresh("rc-source"), "baseGeneration": 0, "appId": r6App,
			"installationId": strconv.Itoa(r6Install), "repositoryId": strconv.Itoa(r6Repository), "approvedBranch": "main",
			"privateKeyRef": r.keyVersion, "webhookSecretRef": r.hookVersion}, extra)
	}
	deployInput := func(git map[string]any) map[string]any {
		return map[string]any{"baseGeneration": generation, "git": with(map[string]any{"sourceSha": r6Commit, "buildPoolRef": r.pool}, git)}
	}
	t.Run("E2E-03", func(t *testing.T) {
		check(t, "GHSA-3frc-cfh9-ch2c", func(t *testing.T) {
			allowed(t, owner.get(t, "the source of the verified Git deployment", source), http.StatusOK)
			invalid(t, owner.plan(t, "source with a malformed approved branch", connect, sourceInput(map[string]any{"approvedBranch": "not a ref"})))
		})
		check(t, "GHSA-cg8g-x23v-5fw8", func(t *testing.T) {
			allowed(t, owner.get(t, "the source of the verified Git deployment", source), http.StatusOK)
			invalid(t, owner.plan(t, "deploy with a symbolic version", release, deployInput(map[string]any{"sourceSha": "main"})))
		})
		check(t, "GHSA-qxcw-cx35-2hrw", func(t *testing.T) {
			allowed(t, owner.get(t, "the source of the verified Git deployment", source), http.StatusOK)
			invalid(t, owner.plan(t, "override the bound Git origin", release,
				deployInput(map[string]any{"url": "https://git.example.test/rc.git"})))
		})
	})
	project := strings.Split(r.environment, "/")[6]
	aiToken := r.ownerToken(map[string]any{"kind": "ai", "projectRef": project, "scopes": aiScopes, "toolsets": aiToolsets,
		"risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})
	ai := caller{"ai", aiToken, r.api}
	t.Run("E2E-25", func(t *testing.T) {
		check(t, "GHSA-7h26-hg47-p9hx", func(t *testing.T) {
			allowed(t, owner.get(t, "owner reads registered source metadata", source), http.StatusOK)
			hidden(t, ai.get(t, "project AI cannot read source metadata", source))
			hidden(t, ai.plan(t, "project AI cannot connect a source", connect, sourceInput(nil)))
		})
	})
	t.Run("CH-11", func(t *testing.T) {
		for _, c := range []struct {
			id        string
			input     map[string]any
			forbidden bool
		}{
			{"GHSA-6693-xv3f-69px", map[string]any{"sshHost": "git.example.test"}, false},
			{"GHSA-grrj-6xrh-j6vp", map[string]any{"repositoryId": "workspace/repo"}, false},
			{"GHSA-x2p2-qq8g-2mqq", map[string]any{"webhookSecretRef": r.keyVersion}, true},
			{"GHSA-qx24-jhwj-8w6x", map[string]any{"privateKeyRef": r.hookVersion}, true},
		} {
			check(t, c.id, func(t *testing.T) {
				allowed(t, owner.get(t, "the source of the verified Git deployment", source), http.StatusOK)
				reply := owner.plan(t, "refuse an unsupported source credential or identity", connect, sourceInput(c.input))
				if c.forbidden {
					hidden(t, reply)
				} else {
					invalid(t, reply)
				}
			})
		}
		check(t, "GHSA-w6r4-f26v-8g36", func(t *testing.T) {
			allowed(t, owner.get(t, "read the verified deployment registry", r.orgPath+"/registries/"+r.registry.String()), http.StatusOK)
			hidden(t, owner.plan(t, "a webhook key is not a pull credential", registries,
				registryBody(r.peers.registryOrigin(), r.hookVersion.String())))
		})
	})
	notificationKey := r.storeSecret(t, "R6_NOTIFICATION_KEY", "notification", []byte(rand.Text()))
	t.Run("CH-17", func(t *testing.T) {
		for _, c := range []struct{ id, endpoint string }{
			{"GHSA-6693-xv3f-69px", "https://127.0.0.1/hooks"},
			{"GHSA-x2p2-qq8g-2mqq", "https://[::1]/hooks"},
		} {
			notification := r.orgPath + "/notifications/plan"
			allowed(t, owner.plan(t, "accept the supported HTTPS notification endpoint", notification,
				notificationBody("https://hooks.example.test/receive", notificationKey.String())), http.StatusCreated)
			check(t, c.id, func(t *testing.T) {
				invalid(t, owner.plan(t, "refuse notification to a loopback endpoint", notification,
					notificationBody(c.endpoint, notificationKey.String())))
			})
		}
		check(t, "GHSA-qx24-jhwj-8w6x", func(t *testing.T) {
			allowed(t, owner.get(t, "read the verified deployment registry", r.orgPath+"/registries/"+r.registry.String()), http.StatusOK)
			hidden(t, owner.plan(t, "refuse registry access with an unrelated webhook credential", registries,
				registryBody(r.peers.registryOrigin(), r.hookVersion.String())))
		})
		check(t, "GHSA-w6r4-f26v-8g36", func(t *testing.T) {
			allowed(t, owner.get(t, "the registry of the verified Git deployment", r.orgPath+"/registries/"+r.registry.String()), http.StatusOK)
			invalid(t, owner.plan(t, "refuse an origin outside the registry egress policy", registries,
				registryBody("https://127.0.0.1", "")))
		})
	})
}

// builderImageEvidence reads the published artifact, the builder receipt and the separate workload target's
// serving revision. It only reads state committed by the shipped roles.
func (r *r6Installation) builderImageEvidence(t *testing.T, application, operation work.ID) string {
	t.Helper()
	var digest []byte
	require(t, r.admin.QueryRow(r.ctx, `
SELECT b.image_digest
FROM codename.verified_builder_evidence b
JOIN codename.work_receipts w
  ON (w.org_id,w.operation_id,w.step_no,w.sequence_no,w.phase)=(b.org_id,b.operation_id,b.step_no,b.sequence_no,b.receipt_phase)
JOIN codename.revisions rev ON (rev.org_id,rev.verified_build_ref)=(b.org_id,b.id)
JOIN codename.revision_artifacts ra ON (ra.org_id,ra.revision_id)=(rev.org_id,rev.id)
JOIN codename.artifact_submissions ar ON (ar.org_id,ar.id)=(ra.org_id,ra.artifact_id)
JOIN codename.release_target_states st ON (st.org_id,st.serving_revision_id)=(rev.org_id,rev.id)
WHERE b.org_id=$1 AND b.operation_id=$2 AND b.source_id=$3 AND b.verified_commit=$4 AND b.approved_ref='refs/heads/main'
  AND w.agent_id=$5 AND w.target_id=$6 AND rev.application_id=$7 AND rev.source_sha=$4
  AND ar.registry_id=$8 AND ar.digest=b.image_digest AND st.target_id=$9 AND st.phase='Ready'`,
		r.org, operation, r.source, r6Commit, r.builder.agent, r.builder.target, application, r.registry, r.workload.target).Scan(&digest))
	return strings.TrimPrefix(r.peers.registryOrigin(), "https://") + "/" + r6RegistryRepo + "@sha256:" + hex.EncodeToString(digest)
}
