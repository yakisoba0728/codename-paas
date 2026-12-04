//go:build linux && integration

package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
)

// Request shapes shared by the advisory cases. Paths are built from seeded IDs only.

func orgPath(s tenantSeed) string { return "/api/v1/organizations/" + s.Org }

func envPath(s tenantSeed) string {
	return orgPath(s) + "/projects/" + s.Project + "/environments/" + s.Environment
}

func appPath(s tenantSeed, app seededApp) string {
	return orgPath(s) + "/projects/" + app.Project + "/environments/" + app.Environment + "/applications/" + app.ID
}

// crossedEnv names the victim's project and environment under the attacker's own organization.
func (h *advisoryHarness) crossedEnv() string {
	return orgPath(h.own) + "/projects/" + h.victim.Project + "/environments/" + h.victim.Environment
}

func (h *advisoryHarness) crossedApp() string {
	return h.crossedEnv() + "/applications/" + h.victim.App.ID
}

func generation(value int) map[string]any { return map[string]any{"baseGeneration": value} }

func restartPlan(service string) map[string]any {
	return map[string]any{"baseGeneration": 1, "service": service}
}

func with(base map[string]any, extra map[string]any) map[string]any {
	merged := map[string]any{}
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range extra {
		merged[key] = value
	}
	return merged
}

func serverPlan(name string) map[string]any {
	return map[string]any{"name": name, "baseGeneration": 1,
		"spec": map[string]any{"roles": []string{"workload"}, "network": map[string]any{"provider": "byo"}}}
}

// newServerPlan registers a server that does not exist yet, so its base generation is 0.
func newServerPlan(name string) map[string]any { return with(serverPlan(name), generation(0)) }

func groupPlan(name string, servers ...string) map[string]any {
	targets := make([]map[string]string, 0, len(servers))
	for _, server := range servers {
		targets = append(targets, map[string]string{"kind": "Server", "uid": server})
	}
	return map[string]any{"name": name, "baseGeneration": 0, "spec": map[string]any{"runtime": "docker", "targetRefs": targets}}
}

func destinationPlan(name, endpoint, prefix, credential string) map[string]any {
	return map[string]any{"name": name, "endpoint": endpoint, "bucket": "rc-bucket", "prefix": prefix, "credentialRef": credential,
		"baseGeneration": 0}
}

func policyPlan(name, target, destination string) map[string]any {
	return map[string]any{"name": name, "baseGeneration": 0,
		"spec": map[string]any{"targetRef": target, "schedule": "daily", "destinationRef": destination, "retentionDays": 7}}
}

func sourcePlan(name, branch, key, hook string) map[string]any {
	return map[string]any{"name": name, "appId": "11", "installationId": "301", "repositoryId": "401", "approvedBranch": branch,
		"privateKeyRef": key, "webhookSecretRef": hook, "baseGeneration": 0}
}

func bindPlan(app, service string) map[string]any {
	return map[string]any{"baseGeneration": 1, "applicationRef": app, "service": service, "key": "RC_RUNTIME", "version": 1,
		"delivery": "file"}
}

// application is an Application declaration in the attacker's environment; change edits its spec.
func (h *advisoryHarness) application(name string, change func(spec map[string]any)) map[string]any {
	return applicationDocument(name, h.own.App.Group, change)
}

// applicationDocument is an Application declaration placed on group; change edits its spec.
func applicationDocument(name, group string, change func(spec map[string]any)) map[string]any {
	spec := map[string]any{
		"source":     map[string]any{"git": map[string]any{"url": "https://github.com/example/rc.git", "ref": "main"}},
		"services":   map[string]any{"web": map[string]any{"type": "web", "availability": "replicated"}},
		"placements": []map[string]any{{"name": "default", "service": "web", "groupRef": group, "replicas": 1}},
	}
	if change != nil {
		change(spec)
	}
	return map[string]any{"apiVersion": "codename.example/v1alpha1", "kind": "Application", "metadata": map[string]any{"name": name},
		"spec": spec}
}

func documents(items ...map[string]any) map[string]any { return map[string]any{"documents": items} }

func gitSource(url, ref string) func(map[string]any) {
	return func(spec map[string]any) {
		spec["source"] = map[string]any{"git": map[string]any{"url": url, "ref": ref}}
	}
}

// catalogWords splits a path or operation ID into lowercase words.
func catalogWords(text string) []string {
	split := regexp.MustCompile(`[A-Z]?[a-z0-9]+|[A-Z]+`).FindAllString(text, -1)
	words := make([]string, 0, len(split))
	for _, word := range split {
		words = append(words, strings.ToLower(word))
	}
	return words
}

// catalogLacks requires that no operation of the published catalog offers the named capability, by path segment or
// operation ID word, and returns the number of the catalog's paths.
func catalogLacks(t *testing.T, capability string, words []string) int {
	t.Helper()
	spec, err := server.GetSpec()
	require(t, err)
	return catalogLacksExcept(t, spec, capability, words, nil)
}

func catalogLacksExcept(t *testing.T, spec *openapi3.T, capability string, words []string, except func(string, string, *openapi3.Operation) bool) int {
	t.Helper()
	for path, item := range spec.Paths.Map() {
		for method, operation := range item.Operations() {
			if except != nil && except(method, path, operation) {
				continue
			}
			found := append(catalogWords(operation.OperationID), catalogWords(path)...)
			if slices.ContainsFunc(words, func(word string) bool { return slices.Contains(found, word) }) {
				t.Errorf("%s %s (%s) offers %s", method, path, operation.OperationID, capability)
			}
		}
	}
	return len(spec.Paths.Map())
}

// absent requires that no operation of the published catalog offers the named capability, as catalogLacks does, and
// records the check; with probes it also sends the request shapes such a capability would use and requires the
// unrouted answer.
func (h *advisoryHarness) absent(t *testing.T, capability string, words []string, probes ...[2]string) {
	t.Helper()
	paths := catalogLacks(t, capability, words)
	h.recordAndProbeAbsence(t, paths, capability, words, probes...)
}

func (h *advisoryHarness) recordAndProbeAbsence(t *testing.T, paths int, capability string, words []string, probes ...[2]string) {
	t.Helper()
	if h.record != nil {
		request := "no operation offers " + capability + " (" + strings.Join(words, ", ") + ")"
		h.record.Observations = append(h.record.Observations, observation{Phase: "control", Principal: "catalog", Method: "OPENAPI",
			Request: request})
		t.Logf("catalog: %d paths of the published OpenAPI document, %s", paths, request)
	}
	owner := h.as("owner")
	for _, probe := range probes {
		var body any
		if probe[0] != http.MethodGet {
			body = map[string]any{}
		}
		hidden(t, owner.send(t, "unrouted "+probe[0]+" "+capability, probe[0], probe[1], body, idempotent()))
	}
}

// terminalAbsent is the v0.1 answer to the terminal, exec and attach advisories: no such operation exists and the
// shapes those products used are unrouted.
func (h *advisoryHarness) terminalAbsent(t *testing.T) {
	t.Helper()
	app := appPath(h.own, h.own.App)
	h.absent(t, "a terminal, exec or attach channel", []string{"exec", "terminal", "attach", "shell", "console", "tty", "websocket"},
		[2]string{http.MethodPost, app + "/exec"}, [2]string{http.MethodGet, app + "/terminal"},
		[2]string{http.MethodGet, app + "/services/web/attach"}, [2]string{http.MethodPost, orgPath(h.own) + "/servers/" + h.own.App.Server + "/terminal"})
}

func (h *advisoryHarness) scheduleAbsent(t *testing.T) {
	t.Helper()
	h.absent(t, "scheduled jobs", []string{"schedule", "schedules", "cron", "crons", "job", "jobs"},
		[2]string{http.MethodPost, envPath(h.own) + "/schedules/plan"}, [2]string{http.MethodPost, orgPath(h.own) + "/cron/run"})
}

func (h *advisoryHarness) sshAbsent(t *testing.T) {
	t.Helper()
	h.absent(t, "SSH keys or SSH installation", []string{"ssh", "keys", "install"},
		[2]string{http.MethodGet, orgPath(h.own) + "/ssh-keys"}, [2]string{http.MethodPost, orgPath(h.own) + "/servers/" + h.own.App.Server + "/install"})
}

// restoreWords are the catalog words of a restore or a database import.
var restoreWords = []string{"restore", "restores", "database", "databases", "dump"}

func (h *advisoryHarness) restoreAbsent(t *testing.T) {
	t.Helper()
	h.absent(t, "a restore or database import", restoreWords,
		[2]string{http.MethodPost, "/api/v1/backups/" + h.own.Backup + "/restore"}, [2]string{http.MethodPost, envPath(h.own) + "/databases/import"})
}

const (
	membershipChanges = "direct membership, role or invitation changes"
	accountDeletePath = "/api/v1/organizations/{orgId}/users/{userId}/delete/plan"
	// The generated server catalog uses the exported Go operation ID.
	accountDeleteOperation = "PlanUserAccountDelete"
)

var membershipWords = []string{"member", "members", "membership", "memberships", "role", "roles", "invite", "invitation", "invitations", "user", "users"}

func TestMembershipChangeCatalog(t *testing.T) {
	membershipCatalogLacks(t)
}

func membershipCatalogLacks(t *testing.T) int {
	t.Helper()
	spec, err := server.GetSpec()
	require(t, err)
	item := spec.Paths.Value(accountDeletePath)
	action := model.PlanUserAccountDelete
	if item == nil || item.Post == nil || item.Post.OperationID != accountDeleteOperation {
		t.Fatalf("POST %s must publish %s", accountDeletePath, accountDeleteOperation)
	}
	plan := item.Post
	humanOnly := openapi3.SecurityRequirements{{"HumanBearer": {}}}
	if !reflect.DeepEqual(plan.Security, &humanOnly) || plan.Extensions["x-codename-policy"] != "human-mfa" ||
		plan.Extensions["x-codename-risk"] != string(model.RiskDestructive) {
		t.Errorf("%s must remain a human-only destructive plan under the human-mfa policy", action)
	}
	created := plan.Responses.Value("201")
	mcp, _ := plan.Extensions["x-codename-mcp"].(map[string]any)
	if created == nil || created.Ref != "#/components/responses/PlanCreated" || mcp["exposure"] != "excluded" {
		t.Errorf("%s must return a ChangePlan and remain excluded from MCP", action)
	}
	rule, ok := policy.Lookup(action)
	if !ok || rule.Permission != "human-mfa" || rule.Risk != model.RiskDestructive ||
		!policy.HumanFreshMFA(action, model.CheckpointRevocationPlan(action)) {
		t.Errorf("%s must require a human MFA session and fresh MFA when applying the plan", action)
	}
	apply := spec.Paths.Value("/api/v1/change-plans/{planId}/apply")
	if apply == nil || apply.Post == nil {
		t.Fatal("the common plan apply operation is missing")
	}
	headers := apply.Post.Parameters
	if digest := headers.GetByInAndName("header", "If-Match"); digest == nil || !digest.Required ||
		headers.GetByInAndName("header", "Codename-Step-Up") == nil {
		t.Errorf("%s must apply through the common plan digest and step-up headers", action)
	}
	return catalogLacksExcept(t, spec, membershipChanges, membershipWords, func(method, path string, operation *openapi3.Operation) bool {
		return method == http.MethodPost && path == accountDeletePath && operation.OperationID == accountDeleteOperation
	})
}

func (h *advisoryHarness) roleAbsent(t *testing.T) {
	t.Helper()
	paths := membershipCatalogLacks(t)
	h.recordAndProbeAbsence(t, paths, membershipChanges, membershipWords,
		[2]string{http.MethodPost, orgPath(h.own) + "/members/" + h.subject + "/role"}, [2]string{http.MethodPost, orgPath(h.own) + "/invitations"})
}

func (h *advisoryHarness) fileAbsent(t *testing.T) {
	t.Helper()
	h.absent(t, "file upload or archive extraction", []string{"upload", "uploads", "file", "files", "zip", "extract"},
		[2]string{http.MethodPost, envPath(h.own) + "/uploads"}, [2]string{http.MethodPost, envPath(h.own) + "/files/extract"})
}

func (h *advisoryHarness) statsAbsent(t *testing.T) {
	t.Helper()
	h.absent(t, "a runtime statistics stream", []string{"stats", "metrics", "top"},
		[2]string{http.MethodGet, appPath(h.own, h.own.App) + "/stats"})
}

// sweepHidden reads every organization-scoped GET of the catalog in the victim organization, and in the attacker's
// organization with the victim's children, and every global read of a victim resource.
func (h *advisoryHarness) sweepHidden(t *testing.T, who actor) {
	t.Helper()
	spec, err := server.GetSpec()
	require(t, err)
	victim := h.victim
	ids := map[string]string{"orgId": victim.Org, "projectId": victim.Project, "environmentId": victim.Environment,
		"appId": victim.App.ID, "revisionId": victim.App.Revision, "serverId": victim.App.Server, "agentId": victim.App.Agent,
		"targetId": victim.App.Target, "placementGroupId": victim.App.Group, "enrollmentId": victim.Enrollment,
		"routeId": victim.Route, "providerAccountId": victim.Account, "tunnelId": victim.Tunnel, "secretRefId": victim.Secret,
		"volumeClaimId": victim.Volume, "sourceId": victim.Source, "registryId": victim.App.Registry, "notificationId": victim.Channel,
		"approvalId": victim.Approval, "tokenId": victim.Token, "operationId": victim.App.Operation, "planId": victim.App.Plan,
		"backupId": victim.Backup, "backupPolicyId": victim.Policy}
	param := regexp.MustCompile(`\{([A-Za-z]+)\}`)
	paths := slices.Sorted(func(yield func(string) bool) {
		for path := range spec.Paths.Map() {
			if !yield(path) {
				return
			}
		}
	})
	swept := 0
	for _, path := range paths {
		if spec.Paths.Value(path).Get == nil || !strings.Contains(path, "{") {
			continue
		}
		operation := spec.Paths.Value(path).Get.OperationID
		if path == "/api/v1/backup-destinations/{targetId}" {
			hidden(t, who.get(t, operation+" victim", "/api/v1/backup-destinations/"+victim.Destination))
			swept++
			continue
		}
		fill := func(names map[string]string) string {
			return param.ReplaceAllStringFunc(path, func(match string) string {
				name := match[1 : len(match)-1]
				if value, ok := names[name]; ok {
					return value
				}
				random, err := (id.Random{}).New()
				require(t, err)
				return random.String()
			})
		}
		hidden(t, who.get(t, operation+" victim", fill(ids)))
		swept++
		if strings.Contains(path, "{orgId}") && strings.Count(path, "{") > 1 {
			names := maps.Clone(ids)
			names["orgId"] = h.own.Org
			hidden(t, who.get(t, operation+" victim children in own organization", fill(names)))
			swept++
		}
	}
	if swept < 50 {
		t.Errorf("swept only %d organization and resource reads", swept)
	}
}

// attackerHookKey is a webhook secret the attacker chose; no hook holds it.
const attackerHookKey = "rc-attacker-webhook-secret"

// deliver posts a GitHub delivery to the webhook listener signed with the own hook's secret, which the worker-side
// verifier holds, so each request shape reaches the check it is about.
func (h *advisoryHarness) deliver(t *testing.T, label, hook, event string, body []byte, headers map[string]string) apiReply {
	t.Helper()
	return h.deliverSigned(t, label, hook, event, body, h.hookKey, headers)
}

// deliverSigned posts a GitHub delivery signed with key.
func (h *advisoryHarness) deliverSigned(t *testing.T, label, hook, event string, body []byte, key string, headers map[string]string) apiReply {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(body)
	sent := map[string]string{"X-GitHub-Event": event, "X-GitHub-Delivery": newUUID(t), "X-Hub-Signature-256": "sha256=" +
		hex.EncodeToString(mac.Sum(nil))}
	for name, value := range headers {
		sent[name] = value
	}
	reply := h.api.send(t, h.api.remote, h.webhook, http.MethodPost, "/api/v1/hooks/github/"+hook, "", body, sent)
	h.observe(t, "internet", label, reply)
	return reply
}

func newUUID(t *testing.T) string {
	t.Helper()
	value, err := (id.Random{}).New()
	require(t, err)
	return value.String()
}
