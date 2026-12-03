//go:build linux && integration

package e2e

import (
	"bytes"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// markupNames are project names a view would run or restyle if it rendered them as markup. GHSA-h52r-jxv9-9vhf
// stored the first form in a project name and ran it in the management UI of whoever opened the project.
var markupNames = []string{
	`<script>alert(document.domain)</script>`,
	`rc"><img src=x onerror=alert(1)>`,
	`rc</title><svg onload=alert(1)>`,
	`rc<style>*{background:url(//attacker.example/x)}</style>`,
	`javascript:alert(1)`,
	`rc-&lt;b&gt;`,
}

var inertMedia = []string{"application/json", "application/problem+json", "application/x-ndjson"}

// managementCases are the UI-12 bindings of the v0.1 CP cell, which SEC-REQ-012 checks at the management entry point;
// rendering in the web console is the v0.2 cell. Names stay free of markup, every answer is inert, and no request for
// another origin or host reaches an operation, a stream or a step-up proof.
func managementCases() []advisoryCase {
	return []advisoryCase{
		{"GHSA-h52r-jxv9-9vhf", func(t *testing.T, h *advisoryHarness) {
			headers := idempotent()
			headers["Origin"] = h.api.origin
			reply := h.as("owner").send(t, "plan an own project from the management origin", http.MethodPost,
				orgPath(h.own)+"/projects/plan", projectBody(fresh("rc-project")), headers)
			allowed(t, reply, http.StatusCreated)
			inert(t, reply)
		}, func(t *testing.T, h *advisoryHarness) { h.managementOrigin(t) }},
		{"GHSA-652w-qv22-2r7c", func(t *testing.T, h *advisoryHarness) {
			reply := h.as("owner").send(t, "stream an own operation from the management origin", http.MethodGet,
				operationStream(h.own), nil, streamFrom(h.api.origin))
			allowed(t, reply, http.StatusOK)
			inert(t, reply)
			if !bytes.Contains(reply.body, []byte(`"kind":"end"`)) {
				t.Errorf("%s %s: the stream did not end with its own record: %s", reply.method, redacted(reply.path), truncated(reply.body))
			}
		}, func(t *testing.T, h *advisoryHarness) { h.streamOrigin(t) }},
		{"GHSA-mw6q-2hmg-mhxv", func(t *testing.T, h *advisoryHarness) {
			h.memo["proof"] = h.tokenProof(t)
			headers := idempotentWith(h.tokenProof(t))
			headers["Origin"] = h.api.origin
			reply := h.as("owner").send(t, "issue an own PAT with its step-up from the management origin", http.MethodPost,
				orgPath(h.own)+"/tokens", patBody(), headers)
			allowed(t, reply, http.StatusCreated)
			inert(t, reply)
		}, func(t *testing.T, h *advisoryHarness) { h.proofOrigin(t) }},
	}
}

func projectBody(name string) map[string]any {
	return map[string]any{"name": name, "baseGeneration": 0}
}

// managementOrigin is the attack on a write. Markup in a project name is refused before anything is stored and the
// refusal is inert. A write that does not come from the management origin is refused.
func (h *advisoryHarness) managementOrigin(t *testing.T) {
	t.Helper()
	owner, path := h.as("owner"), orgPath(h.own)+"/projects/plan"
	for _, name := range markupNames {
		reply := owner.plan(t, "project named "+strconv.Quote(name), path, projectBody(name))
		invalid(t, reply)
		inert(t, reply)
		if strings.Contains(name, "<") && bytes.Contains(reply.body, []byte(name)) {
			t.Errorf("the refusal of %q carries the markup verbatim: %s", name, truncated(reply.body))
		}
	}
	for _, shape := range h.foreignRequests(t) {
		reply := owner.send(t, "project plan with "+shape.label, http.MethodPost, path, projectBody(fresh("rc-project")),
			mergeHeaders(idempotent(), shape.headers))
		refused(t, reply, http.StatusForbidden, "E-AUTH-002")
		inert(t, reply)
	}
}

// streamOrigin is the attack on a stream. The page that may read an operation is not what opens its stream: a stream
// and a log follow need the management origin as well as the credential, and the credential counts in the
// Authorization header only, never as a ticket in the address or a cookie the browser would attach by itself.
func (h *advisoryHarness) streamOrigin(t *testing.T) {
	t.Helper()
	owner, stream := h.as("owner"), operationStream(h.own)
	follow := appPath(h.own, h.own.App) + "/logs?follow=true"
	for _, shape := range h.foreignRequests(t) {
		for _, opened := range [][2]string{{"operation stream", stream}, {"log follow", follow}} {
			reply := owner.send(t, opened[0]+" with "+shape.label, http.MethodGet, opened[1], nil,
				mergeHeaders(streamFrom(""), shape.headers))
			refused(t, reply, http.StatusForbidden, "E-AUTH-002")
			inert(t, reply)
		}
	}
	ticket, anonymous := url.QueryEscape(h.owner), h.as("anonymous")
	for _, name := range []string{"access_token", "token", "ticket"} {
		reply := anonymous.addressed(t, "operation stream with a token as "+name+" in the address", http.MethodGet,
			stream, "&"+name+"="+ticket, nil, streamFrom(h.api.origin))
		unauthenticated(t, reply)
		inert(t, reply)
	}
	for _, name := range []string{"session", "codename_session", "Authorization"} {
		reply := anonymous.send(t, "operation stream with a token as the cookie "+name, http.MethodGet, stream, nil,
			mergeHeaders(streamFrom(h.api.origin), map[string]string{"Cookie": name + "=" + ticket}))
		unauthenticated(t, reply)
		inert(t, reply)
	}
}

// addressed sends a request whose address carries a credential after path and records it under path alone, which
// keeps the credential out of the evidence.
func (a actor) addressed(t *testing.T, label, method, path, credential string, body any, headers map[string]string) apiReply {
	t.Helper()
	reply := a.h.api.call(t, method, path+credential, a.token, body, headers)
	reply.path = path
	a.h.observe(t, a.name, label, reply)
	return reply
}

// proofOrigin is the attack on a step-up proof, the one-use ticket of a sensitive operation. A challenge is not
// issued and a valid proof is not accepted outside the management origin, a proof counts in its header only, and no
// request switches to a terminal channel.
func (h *advisoryHarness) proofOrigin(t *testing.T) {
	t.Helper()
	owner, tokens := h.as("owner"), orgPath(h.own)+"/tokens"
	challenge := map[string]string{"operation": "createToken", "orgRef": h.own.Org,
		"requestDigest": "sha256:" + requestDigest(t, patBody()).String()}
	for _, shape := range h.foreignRequests(t) {
		reply := owner.send(t, "step-up challenge with "+shape.label, http.MethodPost, "/api/v1/auth/step-up/challenge", challenge, shape.headers)
		refused(t, reply, http.StatusForbidden, "E-AUTH-002")
		inert(t, reply)
		reply = owner.send(t, "PAT with a valid step-up and "+shape.label, http.MethodPost, tokens, patBody(),
			mergeHeaders(idempotentWith(h.memo["proof"]), shape.headers))
		refused(t, reply, http.StatusForbidden, "E-AUTH-002")
		inert(t, reply)
	}
	// The contract requires the proof header of this operation, so a proof anywhere else is a request without one.
	origin := map[string]string{"Origin": h.api.origin}
	reply := owner.addressed(t, "PAT with a valid step-up in the address", http.MethodPost, tokens,
		"?stepUp="+url.QueryEscape(h.memo["proof"]), patBody(), mergeHeaders(idempotent(), origin))
	malformed(t, reply)
	inert(t, reply)
	reply = owner.send(t, "PAT with a valid step-up as a cookie", http.MethodPost, tokens, patBody(),
		mergeHeaders(idempotent(), origin, map[string]string{"Cookie": "Codename-Step-Up=" + h.memo["proof"]}))
	malformed(t, reply)
	inert(t, reply)
	app := appPath(h.own, h.own.App)
	upgrade := map[string]string{"Origin": h.api.origin, "Connection": "Upgrade", "Upgrade": "websocket",
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
	for _, path := range []string{app + "/terminal", app + "/exec", orgPath(h.own) + "/servers/" + h.own.App.Server + "/terminal"} {
		reply := owner.send(t, "terminal handshake with a valid step-up", http.MethodGet, path, nil,
			mergeHeaders(upgrade, map[string]string{"Codename-Step-Up": h.memo["proof"]}))
		hidden(t, reply)
		inert(t, reply)
	}
	h.terminalAbsent(t)
}

// requestShape is a set of request headers and what it stands for.
type requestShape struct {
	label   string
	headers map[string]string
}

// foreignRequests are requests that do not come from the management origin: from another site, a sandboxed frame,
// another scheme or port, or for a host other than the management host (DNS rebinding included), whatever forwarding
// headers claim.
func (h *advisoryHarness) foreignRequests(t *testing.T) []requestShape {
	t.Helper()
	site, err := url.Parse(h.api.origin)
	require(t, err)
	port, err := strconv.Atoi(site.Port())
	require(t, err)
	foreign := "https://attacker.example"
	forwarded := map[string]string{"X-Forwarded-Host": site.Host, "X-Forwarded-Proto": "https",
		"Forwarded": "host=\"" + site.Host + "\";proto=https", "X-Real-Ip": "127.0.0.1"}
	return []requestShape{
		{"the Origin of another site", map[string]string{"Origin": foreign}},
		{"the Origin of a sandboxed frame", map[string]string{"Origin": "null"}},
		{"the management host over plain HTTP as Origin", map[string]string{"Origin": "http://" + site.Host}},
		{"the management address on another port as Origin", map[string]string{"Origin": "https://" + site.Hostname() + ":" + strconv.Itoa(port%65535+1)}},
		{"the Origin of another site forwarded as the management origin", mergeHeaders(map[string]string{"Origin": foreign}, forwarded)},
		{"the Host of another site resolving to the API", map[string]string{"Host": "attacker.example"}},
		{"the loopback name as Host", map[string]string{"Host": "localhost:" + site.Port()}},
		{"the Host of another site with the management Origin", map[string]string{"Host": "attacker.example", "Origin": h.api.origin}},
		{"the Host of another site forwarded as the management host", mergeHeaders(map[string]string{"Host": "attacker.example"}, forwarded)},
	}
}

// operationStream is the stream of the tenant's seeded operation, bounded so that an opened stream ends by itself.
func operationStream(tenant tenantSeed) string {
	return "/api/v1/operations/" + tenant.App.Operation + "/stream?until=" + url.QueryEscape(time.Now().UTC().Format(time.RFC3339))
}

// streamFrom are the headers of a stream request a page of origin opens; an empty origin leaves Origin to the caller.
func streamFrom(origin string) map[string]string {
	headers := map[string]string{"Accept": "application/x-ndjson"}
	if origin != "" {
		headers["Origin"] = origin
	}
	return headers
}

// mergeHeaders merges header maps; later maps win.
func mergeHeaders(maps ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, headers := range maps {
		for name, value := range headers {
			merged[name] = value
		}
	}
	return merged
}

// inert requires an answer a browser neither renders nor frames: a JSON or JSON-lines media type, no MIME sniffing,
// and a content policy that loads nothing and forbids framing.
func inert(t *testing.T, reply apiReply) {
	t.Helper()
	media, _, err := mime.ParseMediaType(reply.header.Get("Content-Type"))
	policy := reply.header.Get("Content-Security-Policy")
	if err != nil || !slices.Contains(inertMedia, media) ||
		reply.header.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(policy, "default-src 'none'") || !strings.Contains(policy, "frame-ancestors 'none'") {
		t.Errorf("%s %s: answer is not inert JSON: Content-Type %q, X-Content-Type-Options %q, Content-Security-Policy %q",
			reply.method, redacted(reply.path), reply.header.Get("Content-Type"), reply.header.Get("X-Content-Type-Options"), policy)
	}
}
