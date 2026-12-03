//go:build linux && e2e && integration

package e2e

import (
	"bytes"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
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

// managementCases are the UI-12 bindings of the v0.1 CP cell, which SEC-REQ-012 checks at the management entry point;
// rendering in the web console is the v0.2 cell. Names stay free of markup, every answer is inert JSON, and no request
// for another origin or host reaches an operation.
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
	}
}

func projectBody(name string) map[string]any {
	return map[string]any{"name": name, "baseGeneration": 0}
}

// managementOrigin is the attack of the UI-12 cell. Markup in a project name is refused before anything is stored and
// the refusal is inert. A write from another site, a sandboxed frame, another scheme or port, or for a host other
// than the management host (DNS rebinding included) is refused, whatever forwarding headers claim.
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
	site, err := url.Parse(h.api.origin)
	require(t, err)
	port, err := strconv.Atoi(site.Port())
	require(t, err)
	foreign := "https://attacker.example"
	forwarded := map[string]string{"X-Forwarded-Host": site.Host, "X-Forwarded-Proto": "https",
		"Forwarded": "host=\"" + site.Host + "\";proto=https", "X-Real-Ip": "127.0.0.1"}
	for _, shape := range []struct {
		label   string
		headers map[string]string
	}{
		{"the Origin of another site", map[string]string{"Origin": foreign}},
		{"the Origin of a sandboxed frame", map[string]string{"Origin": "null"}},
		{"the management host over plain HTTP as Origin", map[string]string{"Origin": "http://" + site.Host}},
		{"the management address on another port as Origin", map[string]string{"Origin": "https://" + site.Hostname() + ":" + strconv.Itoa(port%65535+1)}},
		{"the Origin of another site forwarded as the management origin", mergeHeaders(map[string]string{"Origin": foreign}, forwarded)},
		{"the Host of another site resolving to the API", map[string]string{"Host": "attacker.example"}},
		{"the loopback name as Host", map[string]string{"Host": "localhost:" + site.Port()}},
		{"the Host of another site with the management Origin", map[string]string{"Host": "attacker.example", "Origin": h.api.origin}},
		{"the Host of another site forwarded as the management host", mergeHeaders(map[string]string{"Host": "attacker.example"}, forwarded)},
	} {
		headers := mergeHeaders(idempotent(), shape.headers)
		reply := owner.send(t, "project plan with "+shape.label, http.MethodPost, path, projectBody(fresh("rc-project")), headers)
		refused(t, reply, http.StatusForbidden, "E-AUTH-002")
		inert(t, reply)
	}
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

// inert requires an answer a browser neither renders nor frames: a JSON media type, no MIME sniffing, and a content
// policy that loads nothing and forbids framing.
func inert(t *testing.T, reply apiReply) {
	t.Helper()
	media, _, err := mime.ParseMediaType(reply.header.Get("Content-Type"))
	policy := reply.header.Get("Content-Security-Policy")
	if err != nil || (media != "application/json" && media != "application/problem+json") ||
		reply.header.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(policy, "default-src 'none'") || !strings.Contains(policy, "frame-ancestors 'none'") {
		t.Errorf("%s %s: answer is not inert JSON: Content-Type %q, X-Content-Type-Options %q, Content-Security-Policy %q",
			reply.method, reply.path, reply.header.Get("Content-Type"), reply.header.Get("X-Content-Type-Options"), policy)
	}
}
