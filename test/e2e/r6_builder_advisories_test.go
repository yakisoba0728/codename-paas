//go:build linux && integration

package e2e

import (
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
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
				if !maps.Equal(issued, r.issuance(t)) || !slices.Equal(runtime, r.workload.engineState(t)) {
					t.Error("the verification changed issuance or the deployed workload")
				}
				t.Logf("발행 상태 %d개 및 워크로드 자원 %d개 불변", len(issued), len(runtime))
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
