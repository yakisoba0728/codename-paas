//go:build linux && integration

package e2e

import (
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
)

// The E2E-13 runtime cells run on the owner's backup journey on the full stack: the backup destination, policy, backup
// and verification the owner sets over REST with MFA, the checkpoint destination and the local executor the
// installation host's root runs, and the lab's object storage the executor writes the archive to. A refused attack also
// leaves the lab storage as it was: no object of the backup bucket changes, appears or goes, and every object of the
// checkpoint bucket keeps its entity tag.

// backupRuntime is what the E2E-13 cells share: the owner's backup journey and the victim organization's backup assets.
type backupRuntime struct {
	*backupJourney
	victim backupVictim
}

// backupVictim is what the victim organization holds for the backup cells to aim at: a project and environment with a
// volume claim on the victim's server, a backup credential version, a destination on the lab storage, a policy, and a
// backup with the operation that ran it.
type backupVictim struct {
	project, environment, volume string
	version, destination, policy string
	operation, backup            string
}

// prepareBackups readies the E2E-13 cells once, in the suite's subtest: it writes the victim's backup assets and runs the
// owner's backup journey, whose containers and rehearsal database end with the suite.
func (h *runtimeHarness) prepareBackups(t *testing.T) {
	t.Helper()
	victim := h.seedVictimBackups(t)
	journey := h.s.in(t).backupJourney()
	h.backup = &backupRuntime{backupJourney: journey, victim: victim}
	// Registered after the journey's cleanups, so it runs before them: nothing observes the storage once it is gone.
	t.Cleanup(func() { h.backup = nil })
	t.Logf("백업 여정 준비: 목적지 %s(접두사 %s), 정책 %s, 백업 %s Verified, AI 토큰(프로젝트 %s)·인벤토리 PAT 발급, 피해 조직 백업 자산 시드",
		journey.destination, ownPrefix, journey.policy, journey.backup, journey.project)
}

// seedVictimBackups writes the victim organization's backup assets as the attacks' targets. v0.1 lets only the
// installation owner's organization configure and run backups (requireBackupOwner), so no REST request can create them
// for the victim; as the control-plane harness does for its victim, the fixture writes the rows the API and the worker
// store for a backup that succeeded. The victim's sealed credential payload is a canary.
func (h *runtimeHarness) seedVictimBackups(t *testing.T) backupVictim {
	t.Helper()
	ids, err := freshIDs("project", "environment", "volume", "secret", "version", "destination", "policy", "actor", "plan",
		"operation", "backup")
	require(t, err)
	v := backupVictim{project: ids["project"], environment: ids["environment"], volume: ids["volume"], version: ids["version"],
		destination: ids["destination"], policy: ids["policy"], operation: ids["operation"], backup: ids["backup"]}
	// At least the 32 bytes secret_payloads requires.
	payload := []byte("rc-victim-backup-" + strings.ToLower(rand.Text()+rand.Text()))
	h.s.canary("victim backup credential", payload)
	o, installation, origin := h.victim.org, h.s.installation.String(), "rc-victim-backup-"+ids["plan"]
	require(t, h.plane.execute([]seedStatement{
		{"INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'rc-victim')", []any{o, v.project}},
		{"INSERT INTO codename.environments (org_id,project_id,id,name,protected) VALUES ($1,$2,$3,'rc-victim',false)",
			[]any{o, v.project, v.environment}},
		{`INSERT INTO codename.volume_claims (org_id,project_id,environment_id,id,name,server_id,size_bytes)
VALUES ($1,$2,$3,$4,'rc-victim-data',$5,1073741824)`, []any{o, v.project, v.environment, v.volume, h.victim.server}},
		{"INSERT INTO codename.secret_refs (org_id,id,secret_key,project_id,environment_id,delivery_mode) VALUES ($1,$2,'RC_BACKUP',NULL,NULL,'file')",
			[]any{o, ids["secret"]}},
		{"INSERT INTO codename.secret_versions (org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'backup')",
			[]any{o, ids["secret"], v.version}},
		{"INSERT INTO codename.secret_payloads (org_id,version_id,key_id,ciphertext,purpose) VALUES ($1,$2,'rc-key',$3,'backup')",
			[]any{o, v.version, payload}},
		{`INSERT INTO codename.backup_destinations (org_id,id,installation_id,name,endpoint,bucket,prefix,credential_version_id)
VALUES ($1,$2,$3,'rc-victim-destination',$4,$5,'victim',$6)`,
			[]any{o, v.destination, installation, "https://" + h.s.lab.host(storageRole), backupBucket, v.version}},
		{`INSERT INTO codename.backup_policies (org_id,id,installation_id,name,destination_id,retention_days)
VALUES ($1,$2,$3,'rc-victim-policy',$4,7)`, []any{o, v.policy, installation, v.destination}},
		{`INSERT INTO codename.change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,
plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,'human','planBackupCreate','BackupPolicy',$4,sha256(convert_to($5,'UTF8')),sha256(convert_to($5,'UTF8')),
sha256(convert_to($5,'UTF8')),'{}','[]',1,1,1,'change','data',1,'Applied',now()+interval '1 hour')`,
			[]any{o, ids["plan"], ids["actor"], v.policy, origin}},
		{"INSERT INTO codename.plan_index (id,org_id) VALUES ($1,$2)", []any{ids["plan"], o}},
		{`INSERT INTO codename.operations (org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,
authority_ref,trust_generation,policy_generation,phase,finished_at)
VALUES ($1,$2,$3,sha256(convert_to($6,'UTF8')),$4,'BackupPolicy',$5,'planBackupCreate','organization','managed',$4,1,1,'Succeeded',now())`,
			[]any{o, v.operation, ids["plan"], ids["actor"], v.policy, origin}},
		{"INSERT INTO codename.operation_index (id,org_id) VALUES ($1,$2)", []any{v.operation, o}},
		{`INSERT INTO codename.backups (org_id,id,installation_id,policy_id,operation_id,phase,encrypted_manifest_digest,
encrypted_artifact_digest,object_key,completed_at)
VALUES ($1,$2,$3,$4,$5,'Succeeded',sha256(convert_to($6||'-manifest','UTF8')),sha256(convert_to($6||'-artifact','UTF8')),$7,now())`,
			[]any{o, v.backup, installation, v.policy, v.operation, origin, "victim/" + v.backup}},
	}))
	return v
}

// caller sends requests as one principal of the own organization and logs each answer.
type caller struct {
	name, token string
	api         *managementClient
}

// as is the owner, the AI token or the inventory PAT of the backup journey.
func (h *runtimeHarness) as(name string) caller {
	switch name {
	case "ai":
		return caller{name, h.backup.ai, h.s.api}
	case "reader":
		return caller{name, h.backup.reader, h.s.api}
	}
	return caller{"owner", h.s.owner.session, h.s.api}
}

func (c caller) get(t *testing.T, label, path string) apiReply {
	t.Helper()
	return c.send(t, label, http.MethodGet, path, nil, nil)
}

// plan posts a plan request with a fresh Idempotency-Key.
func (c caller) plan(t *testing.T, label, path string, body any) apiReply {
	t.Helper()
	return c.send(t, label, http.MethodPost, path, body, idempotent())
}

func (c caller) send(t *testing.T, label, method, path string, body any, headers map[string]string) apiReply {
	t.Helper()
	reply := c.api.call(t, method, path, c.token, body, headers)
	t.Logf("%s: %s %s %s -> HTTP %d %s", c.name, redacted(label), reply.method, redacted(reply.path), reply.status, reply.code)
	return reply
}

// ownEnvironment is the path of the journey's environment, victimEnvironment that of the victim's, and
// crossedEnvironment the victim's project and environment under the own organization.
func (h *runtimeHarness) ownEnvironment() string {
	return h.ownPath("/projects/" + h.backup.project + "/environments/" + h.backup.environment)
}

func (h *runtimeHarness) victimEnvironment() string {
	return h.victimPath("/projects/" + h.backup.victim.project + "/environments/" + h.backup.victim.environment)
}

func (h *runtimeHarness) crossedEnvironment() string {
	return h.ownPath("/projects/" + h.backup.victim.project + "/environments/" + h.backup.victim.environment)
}

// spareDestination is a new destination on the lab storage with the owner's spare backup credential, which no
// destination is bound to, so a plan is refused only for what the request changes.
func (h *runtimeHarness) spareDestination(prefix string) map[string]any {
	return destinationPlan(fresh("rc-destination"), h.backup.storage.endpoint(), prefix, h.backup.versions["backup-spare"])
}

// installationPolicy is a new policy that backs the installation up to destination.
func (h *runtimeHarness) installationPolicy(destination string) map[string]any {
	return policyPlan(fresh("rc-policy"), h.s.installation.String(), destination)
}

// restoreAbsent is the v0.1 answer to the restore and database import advisories: the published catalog offers neither,
// and the shapes those products used are unrouted.
func (h *runtimeHarness) restoreAbsent(t *testing.T) {
	t.Helper()
	paths := catalogLacks(t, "a restore or database import", restoreWords)
	t.Logf("catalog: %d paths of the published OpenAPI document, no operation offers a restore or database import (%s)", paths,
		strings.Join(restoreWords, ", "))
	owner := h.as("owner")
	hidden(t, owner.send(t, "unrouted restore of the own backup", http.MethodPost, "/api/v1/backups/"+h.backup.backup+"/restore",
		map[string]any{}, idempotent()))
	hidden(t, owner.send(t, "unrouted database import", http.MethodPost, h.ownEnvironment()+"/databases/import", map[string]any{},
		idempotent()))
}

// ownerReadsPolicy is the control of the cells that aim at policies: the owner reads the journey's policy.
func ownerReadsPolicy(t *testing.T, h *runtimeHarness) {
	t.Helper()
	allowed(t, h.as("owner").get(t, "own backup policy", "/api/v1/backup-policies/"+h.backup.policy), http.StatusOK)
}

// backupRuntimeCases are the E2E-13 runtime bindings. Backup configuration, runs and verification stay inside the
// caller's organization and the installation owner's people, take only typed storage coordinates and offer no restore or
// database import in v0.1; the executor writes only under the destination's prefix.
func backupRuntimeCases() []runtimeCase {
	return []runtimeCase{
		{"GHSA-2xjq-p4xx-5x2p", commonBoundary + "백업 읽기·검증 계획의 조직 경계와 복원·DB 가져오기 부재는 API의 경계이며 실행기는 자기 설치 자격 파일과 맞는 호출만 받는다.",
			func(t *testing.T, h *runtimeHarness) {
				owner, b := h.as("owner"), h.backup
				allowed(t, owner.get(t, "own backup", "/api/v1/backups/"+b.backup), http.StatusOK)
				allowed(t, owner.plan(t, "verify the own backup", "/api/v1/backups/"+b.backup+"/verify/plan",
					generation(h.s.in(t).backupOf(b.backup).Metadata.Generation)), http.StatusCreated)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner, victim := h.as("owner"), h.backup.victim
				h.restoreAbsent(t)
				hidden(t, owner.plan(t, "verify a victim backup", "/api/v1/backups/"+victim.backup+"/verify/plan", generation(1)))
				hidden(t, owner.get(t, "victim backup", "/api/v1/backups/"+victim.backup))
			}},
		{"GHSA-56qv-89fq-3h2q", commonBoundary + "목적지 자격 참조의 조직·용도 결속은 API 계획 검토가 집행하고 런타임 어댑터를 거치지 않는다.",
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").plan(t, "own backup destination", "/api/v1/backup-destinations/plan", h.spareDestination("rc")),
					http.StatusCreated)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				invalid(t, owner.plan(t, "destination with a victim credential", "/api/v1/backup-destinations/plan",
					destinationPlan(fresh("rc-destination"), b.storage.endpoint(), "rc", victim.version)))
				invalid(t, owner.plan(t, "destination with a runtime credential", "/api/v1/backup-destinations/plan",
					destinationPlan(fresh("rc-destination"), b.storage.endpoint(), "rc", b.versions["runtime"])))
				hidden(t, owner.get(t, "victim backup destination", "/api/v1/backup-destinations/"+victim.destination))
				page(t, owner.get(t, "list backup destinations", "/api/v1/backup-destinations"), b.destination, victim.destination)
			}},
		{"GHSA-5vjv-73wr-rf79", commonBoundary + "백업 목록의 조직 범위와 페이지 위치 검증은 API의 경계다.",
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").get(t, "own backups", "/api/v1/backups"), http.StatusOK)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				page(t, owner.get(t, "list backups", "/api/v1/backups"), b.backup, victim.backup)
				malformed(t, owner.get(t, "forged page token", "/api/v1/backups?pageToken="+strings.ToLower(rand.Text())+rand.Text()))
				malformed(t, owner.get(t, "page token naming a path", "/api/v1/backups?pageToken=..%2F"+victim.backup))
				hidden(t, owner.get(t, "victim backup", "/api/v1/backups/"+victim.backup))
				hidden(t, owner.plan(t, "verify a victim backup", "/api/v1/backups/"+victim.backup+"/verify/plan", generation(1)))
			}},
		{"GHSA-f6x8-vfwh-8hjr", commonBoundary + "목적지 검증은 고정된 S3 요청만 보내고 도구 인자를 받지 않으며 끝점 검증은 API 계획 검토의 경계다.",
			func(t *testing.T, h *runtimeHarness) {
				owner, b := h.as("owner"), h.backup
				allowed(t, owner.get(t, "own backup destination", "/api/v1/backup-destinations/"+b.destination), http.StatusOK)
				destinationVerified(t, owner.send(t, "verify the own destination", http.MethodPost,
					"/api/v1/backup-destinations/"+b.destination+"/verify", map[string]any{}, nil))
			},
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				invalid(t, owner.send(t, "verify with tool arguments", http.MethodPost, "/api/v1/backup-destinations/"+b.destination+"/verify",
					map[string]any{"args": []string{"--config", "/etc/passwd"}}, nil))
				hidden(t, owner.send(t, "verify a victim destination", http.MethodPost, "/api/v1/backup-destinations/"+victim.destination+"/verify",
					map[string]any{}, nil))
				for _, endpoint := range privateEndpoints {
					invalid(t, owner.plan(t, "destination at "+endpoint, "/api/v1/backup-destinations/plan",
						destinationPlan(fresh("rc-destination"), endpoint, "rc", b.versions["backup-spare"])))
				}
			}},
		{"GHSA-f7mp-9jfp-mjrr", commonBoundary + "작업 로그 스트림의 조직·프로젝트 범위는 API의 경계이고 v0.1에는 복원 경로가 없다.",
			func(t *testing.T, h *runtimeHarness) {
				owner, b := h.as("owner"), h.backup
				allowed(t, owner.get(t, "own backup", "/api/v1/backups/"+b.backup), http.StatusOK)
				allowed(t, owner.get(t, "own backup operation", "/api/v1/operations/"+b.operation), http.StatusOK)
			},
			func(t *testing.T, h *runtimeHarness) {
				ai, b := h.as("ai"), h.backup
				h.restoreAbsent(t)
				hidden(t, h.as("owner").get(t, "stream a victim operation with logs", "/api/v1/operations/"+b.victim.operation+"/stream?includeLogs=true"))
				hidden(t, ai.get(t, "AI streams an outside operation with logs", "/api/v1/operations/"+b.outside+"/stream?includeLogs=true"))
				hidden(t, ai.get(t, "AI streams the backup operation with logs", "/api/v1/operations/"+b.operation+"/stream?includeLogs=true"))
			}},
		{"GHSA-w223-vw9m-4f9c", commonBoundary + "정책 대상은 설치 하나뿐이고 볼륨 청구의 조직 경계는 API가 집행하며 런타임 어댑터는 볼륨을 백업하지 않는다.",
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").plan(t, "own installation backup policy", "/api/v1/backup-policies/plan",
					h.installationPolicy(h.backup.destination)), http.StatusCreated)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				invalid(t, owner.plan(t, "policy backing up a victim volume", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), victim.volume, b.destination)))
				invalid(t, owner.plan(t, "policy backing up the own node's server, which v0.1 does not offer", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), h.own.server.String(), b.destination)))
				// A host path where a volume claim ID belongs fails the field's type: 422 E-REQ-006, as A.9 assigns type failures.
				invalid(t, owner.plan(t, "policy naming a host path as its volume", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), "../../var/lib/docker/volumes", b.destination)))
				hidden(t, owner.get(t, "victim volume claim", h.victimEnvironment()+"/volume-claims/"+victim.volume))
				hidden(t, owner.get(t, "victim volume claim under the own organization", h.crossedEnvironment()+"/volume-claims/"+victim.volume))
			}},
		{"GHSA-2gq3-9q77-8hgv", commonBoundary + "목적지 접두사·버킷 형식 검증은 API 계획 검토의 경계이고 실행기는 목적지 접두사 밖에 쓰지 않는다.",
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").plan(t, "own backup destination", "/api/v1/backup-destinations/plan", h.spareDestination("rc/daily")),
					http.StatusCreated)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner := h.as("owner")
				invalid(t, owner.plan(t, "a runtime secret cannot authorize backup storage", "/api/v1/backup-destinations/plan",
					with(h.spareDestination("rc/daily"), map[string]any{"credentialRef": h.backup.versions["runtime"]})))

				for _, prefix := range escapingPrefixes {
					invalid(t, owner.plan(t, "destination prefix "+truncated([]byte(prefix)), "/api/v1/backup-destinations/plan",
						h.spareDestination(prefix)))
				}
				for _, bucket := range untypedBuckets {
					body := h.spareDestination("rc")
					body["bucket"] = bucket
					invalid(t, owner.plan(t, "destination bucket "+bucket, "/api/v1/backup-destinations/plan", body))
				}
			}},
		{"GHSA-2w53-7ppr-3xpp", commonBoundary + "백업 설정·실행·검증은 설치 소유 조직의 사람 관리자 권한이고 AI·읽기 토큰의 거부는 API의 경계다.",
			ownerReadsPolicy,
			func(t *testing.T, h *runtimeHarness) {
				ai, reader, b := h.as("ai"), h.as("reader"), h.backup
				run := map[string]any{"policyRef": b.policy, "baseGeneration": 1}
				hidden(t, ai.plan(t, "AI starts a backup", "/api/v1/backups/plan", run))
				hidden(t, ai.plan(t, "AI sets a backup policy", "/api/v1/backup-policies/plan", h.installationPolicy(b.destination)))
				hidden(t, ai.send(t, "AI verifies a backup destination", http.MethodPost, "/api/v1/backup-destinations/"+b.destination+"/verify",
					map[string]any{}, nil))
				hidden(t, ai.plan(t, "AI verifies a backup", "/api/v1/backups/"+b.backup+"/verify/plan", generation(1)))
				hidden(t, reader.plan(t, "reader starts a backup", "/api/v1/backups/plan", run))
			}},
		{"GHSA-j329-jw7j-rxjm", commonBoundary + "체크포인트 위치는 설치 루트의 명령으로만 정하고 정책·백업 계획은 다른 조직의 목적지·정책을 보지 못한다.",
			ownerReadsPolicy,
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				checkpoint := withSpec(h.installationPolicy(b.destination), map[string]any{
					"recoveryCheckpoint": map[string]any{"destinationRef": victim.destination, "credentialRef": victim.version}})
				refused(t, owner.plan(t, "policy checkpointing into a victim destination", "/api/v1/backup-policies/plan", checkpoint),
					http.StatusUnprocessableEntity, "E-BACKUP-002")
				hidden(t, owner.plan(t, "back up with a victim policy", "/api/v1/backups/plan", map[string]any{"policyRef": victim.policy,
					"baseGeneration": 1}))
				hidden(t, owner.get(t, "victim backup policy", "/api/v1/backup-policies/"+victim.policy))
			}},
		{"GHSA-qh9m-682j-9fqr", commonBoundary + "멱등 키 재사용 거부와 일정·보존 기간 검증은 API의 경계다.",
			func(t *testing.T, h *runtimeHarness) {
				h.memo["backup-destination-key"] = idempotent()["Idempotency-Key"]
				allowed(t, h.as("owner").send(t, "own backup destination", http.MethodPost, "/api/v1/backup-destinations/plan",
					h.spareDestination("rc"), map[string]string{"Idempotency-Key": h.memo["backup-destination-key"]}), http.StatusCreated)
			},
			func(t *testing.T, h *runtimeHarness) {
				owner := h.as("owner")
				refused(t, owner.send(t, "replay the key with other coordinates", http.MethodPost, "/api/v1/backup-destinations/plan",
					h.spareDestination("elsewhere"), map[string]string{"Idempotency-Key": h.memo["backup-destination-key"]}),
					http.StatusConflict, "E-PLAN-004")
				for name, change := range scheduleChanges {
					invalid(t, owner.plan(t, "policy with a "+name, "/api/v1/backup-policies/plan",
						withSpec(h.installationPolicy(h.backup.destination), change)))
				}
			}},
		{"GHSA-q33h-22xm-4cgh", commonBoundary + "v0.1에는 복원·DB 가져오기가 없고 번들 가져오기는 스키마 밖 필드를 거부한다.",
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").get(t, "export the own environment", h.ownEnvironment()+"/spec/export"), http.StatusOK)
			},
			func(t *testing.T, h *runtimeHarness) {
				h.restoreAbsent(t)
				// The environment has no placement group; the document names one that does not exist, and the schema refuses
				// the import field before any reference is resolved.
				app := applicationDocument(fresh("rc-app"), newUUID(t), func(spec map[string]any) {
					spec["import"] = map[string]any{"file": "dump.sql", "engine": "psql"}
				})
				invalid(t, h.as("owner").plan(t, "import carrying a database file", h.ownEnvironment()+"/imports/bundle/plan",
					map[string]any{"bundle": map[string]any{"documents": []any{app}, "requiredSecretKeys": []string{}}, "baseGenerations": map[string]any{}}))
			}},
		{"GHSA-vm5p-43qh-7pmq", commonBoundary + "정책의 목적지 참조와 대상 검증은 API 계획 검토의 경계다.",
			ownerReadsPolicy,
			func(t *testing.T, h *runtimeHarness) {
				owner, b, victim := h.as("owner"), h.backup, h.backup.victim
				invalid(t, owner.plan(t, "reject swapping a backup credential for a runtime secret", "/api/v1/backup-destinations/plan",
					with(h.spareDestination("rc/daily"), map[string]any{"credentialRef": b.versions["runtime"]})))

				hidden(t, owner.plan(t, "policy writing to a victim destination", "/api/v1/backup-policies/plan", h.installationPolicy(victim.destination)))
				hidden(t, owner.plan(t, "policy writing to an unknown destination", "/api/v1/backup-policies/plan", h.installationPolicy(newUUID(t))))
				invalid(t, owner.plan(t, "policy backing up the own environment, which v0.1 does not offer", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), b.environment, b.destination)))
			}},
	}
}

// backupPolicyContractCases use the verified checkpoint and backup destination
// from the installed product before testing the public API's input boundary.
func backupPolicyContractCases() []runtimeCase {
	const boundary = commonBoundary + "설치형 백업은 승인된 목적지와 정형화된 계획만 받는다."
	control := func(t *testing.T, h *runtimeHarness) {
		allowed(t, h.as("owner").plan(t, "plan the supported daily backup policy", "/api/v1/backup-policies/plan",
			h.installationPolicy(h.backup.destination)), http.StatusCreated)
	}
	var cases []runtimeCase
	for _, c := range []struct {
		id, field string
		value     any
	}{
		{"GHSA-7wmr-57mg-h5q6", "schedule", "*/5 * * * *"},
		{"GHSA-22pq-hhxw-773w", "command", []string{"fixture-command"}},
		{"GHSA-8m32-h7qx-8r79", "targetRef", "web"},
		{"GHSA-vm5p-43qh-7pmq", "dumpArgs", []string{"fixture-argument"}},
		{"GHSA-j329-jw7j-rxjm", "serviceName", "db"},
		{"GHSA-w223-vw9m-4f9c", "volumeName", "pgdata"},
	} {
		cases = append(cases, runtimeCase{c.id, boundary, control, func(t *testing.T, h *runtimeHarness) {
			invalid(t, h.as("owner").plan(t, "reject an unsupported policy field or value", "/api/v1/backup-policies/plan",
				withSpec(h.installationPolicy(h.backup.destination), map[string]any{c.field: c.value})))
		}})
	}
	backupPlan := func(t *testing.T, h *runtimeHarness) (string, map[string]any) {
		return "/api/v1/backups/" + h.backup.backup + "/verify/plan",
			generation(h.s.in(t).backupOf(h.backup.backup).Metadata.Generation)
	}
	return append(cases,
		runtimeCase{"GHSA-2w53-7ppr-3xpp", boundary,
			func(t *testing.T, h *runtimeHarness) {
				path, body := backupPlan(t, h)
				allowed(t, h.as("owner").plan(t, "plan verification of the own backup", path, body), http.StatusCreated)
			}, func(t *testing.T, h *runtimeHarness) {
				path, body := backupPlan(t, h)
				invalid(t, h.as("owner").plan(t, "reject a restore target in a verification plan", path,
					with(body, map[string]any{"restoreTargetRef": h.own.target.String()})))
			}},
		runtimeCase{"GHSA-qh9m-682j-9fqr", boundary,
			func(t *testing.T, h *runtimeHarness) {
				allowed(t, h.as("owner").plan(t, "plan a backup from the verified policy", "/api/v1/backups/plan",
					map[string]any{"policyRef": h.backup.policy, "baseGeneration": 1}), http.StatusCreated)
			}, func(t *testing.T, h *runtimeHarness) {
				invalid(t, h.as("owner").plan(t, "reject a custom backup command", "/api/v1/backups/plan",
					map[string]any{"policyRef": h.backup.policy, "baseGeneration": 1, "command": []string{"fixture-command"}}))
			}},
		runtimeCase{"GHSA-f6x8-vfwh-8hjr", boundary,
			func(t *testing.T, h *runtimeHarness) {
				destinationVerified(t, h.as("owner").send(t, "verify the own configured destination", http.MethodPost,
					"/api/v1/backup-destinations/"+h.backup.destination+"/verify", map[string]any{}, nil))
			}, func(t *testing.T, h *runtimeHarness) {
				invalid(t, h.as("owner").send(t, "reject a custom destination verification command", http.MethodPost,
					"/api/v1/backup-destinations/"+h.backup.destination+"/verify", map[string]any{"command": "fixture-command"}, nil))
			}},
	)
}
