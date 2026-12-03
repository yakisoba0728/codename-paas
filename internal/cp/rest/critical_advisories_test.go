package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/codename-dev/codename/internal/cp/rest/middleware"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const (
	advisoryUID = "00000000-0000-4000-8000-000000000009"
	advisoryOrg = "/api/v1/organizations/" + advisoryUID
	advisoryApp = advisoryOrg + "/projects/" + advisoryUID + "/environments/" + advisoryUID + "/applications/" + advisoryUID
	advisorySHA = "0123456789abcdef0123456789abcdef01234567"
	appService  = "documents.0.spec.services.web."
)

// Control bodies are complete inputs that pass the published schema and reach authorization.
var advisoryBodies = map[string]string{
	"planAppDeploy":  `{"baseGeneration":1,"git":{"sourceSha":"` + advisorySHA + `"}}`,
	"planAppRestart": `{"baseGeneration":1,"service":"web"}`,
	"planSpecApply": `{"baseGenerations":{},"documents":[{"apiVersion":"codename.example/v1alpha1","kind":"Application",
		"metadata":{"name":"web"},"spec":{"services":{"web":{"type":"web","availability":"replicated",
		"image":"registry.example.test/team/web@sha256:` + strings.Repeat("a", 64) + `"}},
		"placements":[{"name":"main","service":"web","groupRef":"` + advisoryUID + `","replicas":1}]}},
		{"apiVersion":"codename.example/v1alpha1","kind":"Route","metadata":{"name":"web"},"spec":{"host":"app.example.test",
		"applicationRef":"` + advisoryUID + `","service":"web","port":"http","exposure":{"mode":"edge"},"dns":{"mode":"manual"},
		"routing":{"mode":"single","groupRefs":["` + advisoryUID + `"]}}}]}`,
	"planSourceConnect": `{"name":"web","appId":"1","installationId":"2","repositoryId":"3","approvedBranch":"main",
		"privateKeyRef":"` + advisoryUID + `","webhookSecretRef":"` + advisoryUID + `","baseGeneration":0}`,
	"planRegistrySet": `{"name":"main","origin":"https://registry.example.test","repository":"team/web","baseGeneration":0}`,
	"planBackupDestination": `{"name":"offsite","endpoint":"https://s3.example.test","bucket":"backups","prefix":"org-a",
		"credentialRef":"` + advisoryUID + `","baseGeneration":0}`,
	"verifyBackupDestination": `{}`,
	"planBackupPolicySet": `{"name":"nightly","baseGeneration":0,"spec":{"targetRef":"` + advisoryUID + `","schedule":"daily",
		"destinationRef":"` + advisoryUID + `","retentionDays":7}}`,
	"planBackupCreate": `{"policyRef":"` + advisoryUID + `","baseGeneration":1}`,
	"planBackupVerify": `{"baseGeneration":1}`,
	"planServerAdd":    `{"name":"node-1","baseGeneration":0,"spec":{"roles":["workload"],"network":{"provider":"byo"}}}`,
	"planServerEdit":   `{"name":"node-1","baseGeneration":1,"spec":{"roles":["workload"],"network":{"provider":"byo"}}}`,
}

type authorizationLog []Authorization

func (log *authorizationLog) authorize(_ context.Context, auth Authorization) (ports.Principal, error) {
	*log = append(*log, auth)
	return ports.Principal{}, errcode.AUTH002
}

type advisoryAPI struct {
	t          *testing.T
	handler    http.Handler
	operations map[routeKey]operation
	calls      authorizationLog
}

func newAdvisoryAPI(t *testing.T) *advisoryAPI {
	t.Helper()
	doc, err := server.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := catalog(doc)
	if err != nil {
		t.Fatal(err)
	}
	api := &advisoryAPI{t: t, operations: operations}
	service := &strictServer{deps: Dependencies{Authorize: api.calls.authorize}}
	api.handler, err = register(service, service.authorize(management), management, middleware.UnixOrigin(), operations)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

var pathParameter = regexp.MustCompile(`\{([A-Za-z]+)\}`)

func (api *advisoryAPI) operation(id string) (routeKey, operation) {
	api.t.Helper()
	for key, op := range api.operations {
		if op.id == id && op.surface == management {
			return key, op
		}
	}
	api.t.Fatalf("operation %s is not exposed", id)
	return routeKey{}, operation{}
}

func (api *advisoryAPI) send(method, path string, body map[string]any) (int, errcode.Code) {
	api.t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			api.t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	request := httptest.NewRequestWithContext(api.t.Context(), method, path, reader)
	request.Host = "unix.invalid"
	request.Header.Set("Authorization", "Bearer cdn_pat_fixture")
	request.Header.Set("Idempotency-Key", "critical-advisory-0001")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	api.handler.ServeHTTP(response, request)
	var problem errcode.Problem
	_ = json.Unmarshal(response.Body.Bytes(), &problem)
	return response.Code, problem.Code
}

// control sends the complete input for id and requires one authorization with the operation's own policy.
func (api *advisoryAPI) control(id string) {
	api.t.Helper()
	key, op := api.operation(id)
	api.calls = nil
	status, code := api.send(key.method, advisoryPath(key.path, nil), advisoryBody(api.t, id))
	if status != http.StatusNotFound || code != errcode.RES001 || len(api.calls) != 1 ||
		api.calls[0].Operation != id || api.calls[0].Policy != op.policy {
		api.t.Fatalf("control %s did not reach authorization: %d %s %+v", id, status, code, api.calls)
	}
	api.calls = nil
}

// reject requires the advisory input to fail before authorization so no handler or store runs.
func (api *advisoryAPI) reject(method, path string, body map[string]any, want errcode.Code) {
	api.t.Helper()
	status, code := api.send(method, path, body)
	entry, _ := errcode.Lookup(want)
	if code != want || status != entry.HTTPStatus || len(api.calls) != 0 {
		api.t.Fatalf("%s %s: %d %s, authorizations %d", method, path, status, code, len(api.calls))
	}
	api.t.Logf("%s %s rejected with %s; authorization and handler calls 0", method, path, code)
}

func (api *advisoryAPI) unexposed(feature string) {
	api.t.Helper()
	for key, op := range api.operations {
		if strings.Contains(strings.ToLower(key.path+" "+op.id), feature) {
			api.t.Fatalf("catalog exposes %s through %s %s", feature, key.method, key.path)
		}
	}
}

func advisoryPath(template string, params map[string]string) string {
	return pathParameter.ReplaceAllStringFunc(template, func(match string) string {
		if value, ok := params[match[1:len(match)-1]]; ok {
			return value
		}
		return advisoryUID
	})
}

func advisoryBody(t *testing.T, id string) map[string]any {
	t.Helper()
	text, ok := advisoryBodies[id]
	if !ok {
		return nil
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(text), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// put replaces one dotted field; numeric segments index arrays.
func put(t *testing.T, body map[string]any, field string, value any) {
	t.Helper()
	parts := strings.Split(field, ".")
	var node any = body
	for _, part := range parts[:len(parts)-1] {
		switch current := node.(type) {
		case map[string]any:
			node = current[part]
		case []any:
			index, err := strconv.Atoi(part)
			if err != nil || index >= len(current) {
				t.Fatalf("invalid field %s", field)
			}
			node = current[index]
		}
	}
	object, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("field %s has no object parent", field)
	}
	object[parts[len(parts)-1]] = value
}

type advisoryRequest struct {
	suite, id, op string
	field         string
	value         any
	params        map[string]string
	route         string // "METHOD path" that the catalog must not serve
	feature       string
	code          errcode.Code
}

var advisoryRequests = []advisoryRequest{
	{suite: "CT-POL-01", id: "GHSA-vx6x-6559-x35r", op: "planAppRestart", route: "POST " + advisoryApp + "/terminal", feature: "terminal", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-mw6q-2hmg-mhxv", op: "planAppRestart", route: "POST " + advisoryApp + "/terminal/tickets", feature: "ticket", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-3frc-cfh9-ch2c", op: "planAppDeploy", field: "git.branch", value: "main;id", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-cg8g-x23v-5fw8", op: "planAppDeploy", field: "git.sourceSha", value: "main", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-qxcw-cx35-2hrw", op: "planAppDeploy", field: "git.url", value: "https://git.example.test/team/web.git", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-jj6h-388v-9rwm", op: "planAppDeploy", field: "placementRefs", value: []any{"swarm-manager-1"}, code: errcode.REQ001},
	{suite: "CT-POL-01", id: "GHSA-5cg9-38qj-8mc3", op: "planSpecApply", field: "documents.0.spec.source",
		value: map[string]any{"git": map[string]any{"url": "ssh://git.example.test/team/web.git", "ref": "main"}}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-5cvm-v3wv-2gw3", op: "planSpecApply", field: appService + "command", value: []any{"sh", "-c", "date"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-72vm-7pc2-x95w", op: "planSpecApply", field: appService + "schedule", value: "*/5 * * * *", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-j395-3pqh-9r5g", op: "planSpecApply", field: appService + "network", value: "host", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-gjqq-6r35-w3r8", op: "planSpecApply", field: appService + "labels", value: map[string]any{"lifecycle.pre-update": "true"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-grrj-6xrh-j6vp", op: "planSourceConnect", field: "repositoryId", value: "workspace/web", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-x2p2-qq8g-2mqq", op: "planSourceConnect", field: "apiBaseUrl", value: "http://git.internal.test", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-qx24-jhwj-8w6x", op: "planSourceConnect", field: "accessToken", value: "synthetic-canary", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-6693-xv3f-69px", op: "planSourceConnect", field: "sshHost", value: "git.example.test:22", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-9x85-7gxq-fcr3", op: "planSourceConnect", route: "POST " + advisoryApp + "/git-receive", feature: "git-receive", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-w6r4-f26v-8g36", op: "planRegistrySet", field: "origin", value: "http://10.0.0.5:5000", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-7wmr-57mg-h5q6", op: "planBackupPolicySet", field: "spec.schedule", value: "*/5 * * * *", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-r89g-h7x9-phr2", op: "planBackupPolicySet", route: "POST " + advisoryOrg + "/schedules/" + advisoryUID + "/run", feature: "schedule", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-22pq-hhxw-773w", op: "planBackupPolicySet", field: "spec.command", value: []any{"pg_dump", "--all"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-8m32-h7qx-8r79", op: "planBackupPolicySet", field: "spec.targetRef", value: "web", code: errcode.REQ001},
	{suite: "CT-POL-01", id: "GHSA-vm5p-43qh-7pmq", op: "planBackupPolicySet", field: "spec.dumpArgs", value: []any{"--file=/var/backups/all.sql"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-j329-jw7j-rxjm", op: "planBackupPolicySet", field: "spec.serviceName", value: "db", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-w223-vw9m-4f9c", op: "planBackupPolicySet", field: "spec.volumeName", value: "pgdata", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-fcgq-jjfg-hrhj", op: "planAppRestart", field: "service", value: "web;rm", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-wmqj-wr9q-327p", op: "planAppRestart", route: "GET " + advisoryApp + "/containers/web-1/logs", feature: "container", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-wcp5-g62q-jfr9", op: "planAppRestart", route: "POST " + advisoryApp + "/uploads/plan", feature: "upload", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-r73h-qr3p-hf7f", op: "getRelease", params: map[string]string{"releaseId": "rv-42;id"}, code: errcode.REQ001},
	{suite: "CT-POL-01", id: "GHSA-2xjq-p4xx-5x2p", op: "planBackupVerify", params: map[string]string{"backupId": "pg-main.dump"}, code: errcode.REQ001},
	{suite: "CT-POL-01", id: "GHSA-2w53-7ppr-3xpp", op: "planBackupVerify", field: "restoreTargetRef", value: advisoryUID, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-f7mp-9jfp-mjrr", op: "planBackupVerify", route: "POST /api/v1/backups/" + advisoryUID + "/restore/plan", feature: "restore", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-q33h-22xm-4cgh", op: "planBackupVerify", route: "POST " + advisoryOrg + "/databases/" + advisoryUID + "/import/plan", feature: "database", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-qh9m-682j-9fqr", op: "planBackupCreate", field: "command", value: []any{"pg_restore"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-2gq3-9q77-8hgv", op: "planBackupDestination", field: "rcloneFlags", value: []any{"--s3-acl=public-read"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-f6x8-vfwh-8hjr", op: "verifyBackupDestination", field: "command", value: "rclone lsd remote:", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-5vjv-73wr-rf79", op: "verifyBackupDestination", route: "GET /api/v1/backup-destinations/" + advisoryUID + "/objects?search=db", feature: "object", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-9f4v-6m79-92m8", op: "planServerEdit", route: "POST " + advisoryOrg + "/servers/" + advisoryUID + "/exec", feature: "exec", code: errcode.RES001},
	{suite: "CT-POL-01", id: "GHSA-v2pj-9x4j-7hcj", op: "planServerEdit", field: "sshKeyRef", value: advisoryUID, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-9wqm-fg79-4748", op: "planServerAdd", field: "ssh", value: map[string]any{"host": "203.0.113.10", "user": "root"}, code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-3w2c-jfr2-9pg9", op: "planServerAdd", field: "sshPrivateKey", value: "synthetic-canary", code: errcode.REQ006},
	{suite: "CT-POL-01", id: "GHSA-xmmr-fhf3-cwwj", op: "planSpecApply", field: "documents.1.spec.service", value: "web.default.svc", code: errcode.REQ006},
	{suite: "CT-VOL-01", id: "GHSA-2xjq-p4xx-5x2p", op: "planSpecApply", field: appService + "volumes",
		value: []any{map[string]any{"claimRef": advisoryUID, "mountPath": "/var/lib/postgresql/data", "hostPath": "/srv/restore"}}, code: errcode.REQ006},
	{suite: "CT-VOL-01", id: "GHSA-wcp5-g62q-jfr9", op: "planSpecApply", field: appService + "volumes",
		value: []any{map[string]any{"claimRef": advisoryUID, "mountPath": "/srv/uploads", "subPath": "../../etc"}}, code: errcode.REQ006},
	{suite: "CT-VOL-01", id: "GHSA-q33h-22xm-4cgh", op: "planSpecApply", field: appService + "volumes",
		value: []any{map[string]any{"claimRef": advisoryUID, "mountPath": "/import", "source": "/srv/dumps/db.sql"}}, code: errcode.REQ006},
	{suite: "CT-VOL-01", id: "GHSA-87rx-r765-9c93", op: "planAppRestart", route: "GET " + advisoryApp + "/stats?appName=web", feature: "stats", code: errcode.RES001},
	{suite: "CT-EDGE-01", id: "GHSA-xmmr-fhf3-cwwj", op: "planSpecApply", field: "documents.1.spec.port", value: "10.0.0.5:8080", code: errcode.REQ006},
}

func TestCriticalAdvisoryRequests(t *testing.T) {
	api := newAdvisoryAPI(t)
	for _, tc := range advisoryRequests {
		t.Run(tc.suite+"/"+tc.id, func(t *testing.T) {
			api.t = t
			api.control(tc.op)
			if tc.route != "" {
				method, path, _ := strings.Cut(tc.route, " ")
				api.reject(method, path, advisoryBody(t, tc.op), tc.code)
				api.unexposed(tc.feature)
				return
			}
			key, _ := api.operation(tc.op)
			body := advisoryBody(t, tc.op)
			if tc.field != "" {
				put(t, body, tc.field, tc.value)
			}
			api.reject(key.method, advisoryPath(key.path, tc.params), body, tc.code)
		})
	}
}

var secretProperty = regexp.MustCompile(`(?i)^(password|passphrase|private_?key|ssh_?(private_?)?key|secret(_?access)?_?key|access_?key(_?id)?|(access_?)?token|credentials?|plaintext|value)$`)

// secretFields lists schema properties that could carry secret material.
func secretFields(path string, ref *openapi3.SchemaRef, seen map[*openapi3.Schema]bool) []string {
	if ref == nil || ref.Value == nil || seen[ref.Value] {
		return nil
	}
	schema := ref.Value
	seen[schema] = true
	var found []string
	for name, property := range schema.Properties {
		if secretProperty.MatchString(name) {
			found = append(found, path+name)
		}
		found = append(found, secretFields(path+name+".", property, seen)...)
	}
	nested := append(append(append(openapi3.SchemaRefs{schema.Items}, schema.AllOf...), schema.OneOf...), schema.AnyOf...)
	for _, item := range nested {
		found = append(found, secretFields(path, item, seen)...)
	}
	return append(found, secretFields(path+"*.", schema.AdditionalProperties.Schema, seen)...)
}

func (api *advisoryAPI) secretFree(id string) {
	api.t.Helper()
	key, op := api.operation(id)
	seen := map[*openapi3.Schema]bool{}
	for status, response := range op.route.Operation.Responses.Map() {
		if !strings.HasPrefix(status, "2") || response.Value == nil {
			continue
		}
		for _, media := range response.Value.Content {
			if found := secretFields("", media.Schema, seen); len(found) != 0 {
				api.t.Fatalf("%s %s response exposes %v", key.method, key.path, found)
			}
		}
	}
}

type advisorySecret struct {
	id    string
	reads []string
	op    string
	field string
	route string
}

var advisorySecrets = []advisorySecret{
	{id: "GHSA-56qv-89fq-3h2q", reads: []string{"getBackupDestination", "listBackupDestination"}, op: "planBackupDestination", field: "secretAccessKey"},
	{id: "GHSA-wx75-vxph-2m2f", reads: []string{"getSource", "listSource"}, op: "planSourceConnect", field: "privateKey"},
	{id: "GHSA-9889-w3j8-rm22", reads: []string{"getSecret", "getRoute", "getVolumeClaim"}, op: "planRegistrySet", field: "password"},
	{id: "GHSA-w9cp-jqfw-4xj9", reads: []string{"getServer", "listServer"}, op: "planServerAdd", field: "privateKey"},
	{id: "GHSA-wg8x-cgq4-vjxj", reads: []string{"getServer"}, op: "planServerAdd", field: "sshKeyId"},
	{id: "GHSA-qwxj-qch7-whpc", reads: []string{"getServer", "getRegistry"}, op: "planServerEdit", field: "credentials"},
	{id: "GHSA-ggrr-wrvr-x83v", reads: []string{"getSecret", "listSecrets"}, op: "planSpecApply",
		route: "POST " + advisoryOrg + "/projects/" + advisoryUID + "/environments/" + advisoryUID + "/clone/plan"},
	{id: "GHSA-7h26-hg47-p9hx", reads: []string{"getSource"}, op: "planSourceConnect", route: "PUT " + advisoryOrg + "/sources/" + advisoryUID + "/files"},
}

func TestCriticalAdvisorySecretResponses(t *testing.T) {
	api := newAdvisoryAPI(t)
	for _, tc := range advisorySecrets {
		t.Run("CT-SEC-01/"+tc.id, func(t *testing.T) {
			api.t = t
			for _, read := range tc.reads {
				api.secretFree(read)
				api.control(read)
			}
			api.control(tc.op)
			if tc.route != "" {
				method, path, _ := strings.Cut(tc.route, " ")
				api.reject(method, path, advisoryBody(t, tc.op), errcode.RES001)
				return
			}
			key, _ := api.operation(tc.op)
			body := advisoryBody(t, tc.op)
			body[tc.field] = "synthetic-canary"
			api.reject(key.method, advisoryPath(key.path, nil), body, errcode.REQ006)
		})
	}
}
