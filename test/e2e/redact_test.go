//go:build linux && integration

package e2e

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// runSecrets lists every credential the run handled: the stacks' canaries, the owners' credentials and what the
// control-plane harness planted, each with its kind. The checks that look for a credential read raw bytes from lists
// of their own; this list serves the one way the harness shows anything it read from outside itself.
var runSecrets secretList

type secretList struct {
	mu     sync.Mutex
	kinds  []string
	values [][]byte
}

// keep adds credentials of one kind. Empty values and values the list holds already are left out.
func (l *secretList) keep(kind string, values ...[]byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, value := range values {
		if len(value) == 0 || slices.ContainsFunc(l.values, func(held []byte) bool { return bytes.Equal(held, value) }) {
			continue
		}
		l.kinds = append(l.kinds, kind)
		l.values = append(l.values, bytes.Clone(value))
	}
}

// label is what a message shows in place of a credential: its kind and its number in the list.
func (l *secretList) label(value []byte) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for index, held := range l.values {
		if bytes.Equal(held, value) {
			return fmt.Sprintf("[%s #%d]", l.kinds[index], index+1)
		}
	}
	return "[unlisted credential]"
}

type heldSecret struct {
	label string
	value []byte
}

// held returns the list, longest value first, so a value that holds another is replaced whole.
func (l *secretList) held() []heldSecret {
	l.mu.Lock()
	secrets := make([]heldSecret, len(l.values))
	for index, value := range l.values {
		secrets[index] = heldSecret{fmt.Sprintf("[%s #%d]", l.kinds[index], index+1), value}
	}
	l.mu.Unlock()
	slices.SortStableFunc(secrets, func(a, b heldSecret) int { return cmp.Compare(len(b.value), len(a.value)) })
	return secrets
}

// Credential patterns cover product tokens, GitHub installation tokens, PEM keys, age identities and PostgreSQL passwords.
var (
	shippedToken = regexp.MustCompile(`cdn_([a-z]{2,10})_[A-Za-z0-9_-]{12,}`)
	githubToken  = regexp.MustCompile(`ghs_[A-Za-z0-9_-]{16,}`)
	privateKey   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	ageIdentity  = regexp.MustCompile(`AGE-SECRET-KEY-[0-9A-Z-]+`)
	dsnPassword  = regexp.MustCompile(`(postgres(?:ql)?://[^:/@\s]*:)[^@\s]+@`)
)

// redacted is how the harness shows output it read from outside itself, a reply body, a role's log, an agent's or a
// command's output, in a failure message, a log line or the evidence: every credential of the run's list becomes its
// label, and a credential of a shape the harness knows but did not list becomes the name of its shape.
func redacted[T ~string | ~[]byte](output T) string {
	shown := []byte(output)
	for _, secret := range runSecrets.held() {
		shown = bytes.ReplaceAll(shown, secret.value, []byte(secret.label))
	}
	shown = shippedToken.ReplaceAll(shown, []byte("[cdn_${1} token]"))
	shown = githubToken.ReplaceAll(shown, []byte("[GitHub installation token]"))
	shown = privateKey.ReplaceAll(shown, []byte("[private key block]"))
	shown = ageIdentity.ReplaceAll(shown, []byte("[age identity]"))
	shown = dsnPassword.ReplaceAll(shown, []byte("${1}[password]@"))
	return string(shown)
}

// withheld stands for output the harness does not show at all: what a root command printed while it handled key
// material or database passwords of which the run's list holds none.
func withheld(output []byte) string {
	return fmt.Sprintf("%d bytes in %d lines, withheld", len(output), bytes.Count(output, []byte("\n")))
}

// showOutput logs output read from outside the harness, redacted.
func showOutput(t testing.TB, what string, output []byte) {
	t.Helper()
	t.Logf("%s:\n%s", what, redacted(output))
}

// TestHarnessWithholdsCredentials plants credentials the way a product regression would leak them and runs the child
// test in a container of its own. Each of the child's subtests hands one of the harness's reporting paths output that
// carries a planted credential: a role log, an agent's output and arguments, a refusal with the right status and code,
// an unexpected answer, a root command's output, an unlisted token, a control-plane observation and an error. Each
// path must fail, and neither the child's whole output, which go test -json turns into the evidence, nor its
// observation record may hold a planted value, raw, hex or base64. A reply that carries the credential it issues
// passes.
func TestHarnessWithholdsCredentials(t *testing.T) {
	if os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_POSTGRES=1: the child runs in the pinned PostgreSQL image")
	}
	dir := t.TempDir()
	planted := plantedCredentials{Canary: rand.Text(), Issued: rand.Text(), Token: "cdn_session_" + base64.RawURLEncoding.EncodeToString([]byte(rand.Text()))}
	runSecrets.keep("planted credential", []byte(planted.Canary), []byte(planted.Issued), []byte(planted.Token))
	encoded, err := json.Marshal(planted)
	require(t, err)
	require(t, os.WriteFile(filepath.Join(dir, "planted.json"), encoded, 0o600))
	binary, err := os.Executable()
	require(t, err)
	args := append([]string{"run", "--rm"}, labelOptions(resourceLabels("cn-e2e-child-"+strings.ToLower(rand.Text()[:10])))...)
	args = append(args, "--network", "none", "--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--tmpfs", "/var/lib/postgresql", "-v", dir+":/child", "-v", binary+":/probe:ro",
		"-e", "CN_E2E_CREDENTIAL_CHILD=/child", "--entrypoint", "/probe", verifyPeerImage,
		"-test.run", "^TestHarnessCredentialChild$", "-test.v", "-test.count=1", "-test.timeout=5m")
	out, err := execargv.RunProductFixtureDocker(t.Context(), args...)
	if err == nil {
		t.Errorf("the child passed: no reporting path failed on its planted credential")
	}
	record, readErr := os.ReadFile(filepath.Join(dir, "observations.jsonl"))
	if readErr != nil {
		t.Errorf("the child left no observation record: %v", readErr)
	}
	outcomes := subtestOutcomes(out)
	for _, name := range childFailures {
		if outcomes[name] != "FAIL" {
			t.Errorf("child subtest %q: %q, want FAIL", name, outcomes[name])
		}
	}
	if outcomes[childPermitted] != "PASS" {
		t.Errorf("child subtest %q: %q, want PASS", childPermitted, outcomes[childPermitted])
	}
	evidence := map[string][]byte{"output": out, "observation record": record}
	for _, value := range []string{planted.Canary, planted.Issued, planted.Token} {
		for form, encoded := range map[string]string{"raw": value, "hex": hex.EncodeToString([]byte(value)),
			"base64": base64.StdEncoding.EncodeToString([]byte(value))} {
			for where, body := range evidence {
				if lines := linesHolding(body, []byte(encoded)); len(lines) > 0 {
					t.Errorf("the child's %s carries %s %s on lines %v", where, runSecrets.label([]byte(value)), form, lines)
				}
			}
		}
	}
	for _, mark := range []string{"[planted credential #", "[cdn_session token]", "withheld", "in its arguments", "credentials leaked"} {
		if !bytes.Contains(out, []byte(mark)) {
			t.Errorf("the child's output lacks %q: a reporting path did not run", mark)
		}
	}
	if t.Failed() {
		showOutput(t, "child output", out)
		return
	}
	t.Logf("자식 실행 종료 실패: 보고 경로 %d개 실패, 계약상 허용된 발급 응답 1개 통과, 심은 값 3개의 원문·hex·base64 0건(출력 %d바이트, 관측 기록 %d바이트)",
		len(childFailures), len(out), len(record))
}

// plantedCredentials are the child's planted values: Canary a credential the child lists, Issued one a reply issues,
// Token one of a shipped kind the child never lists.
type plantedCredentials struct{ Canary, Issued, Token string }

// childFailures are the child's subtests that must fail and childPermitted the one that must pass.
var childFailures = []string{"role_log", "agent_output", "agent_arguments", "refusal_with_a_credential", "unexpected_answer",
	"root_command_output", "unlisted_token", "control-plane_observation", "error"}

const childPermitted = "issued_credential"

var subtestResult = regexp.MustCompile(`(?m)^\s*--- (PASS|FAIL|SKIP): TestHarnessCredentialChild/(\S+)`)

// linesHolding numbers, from 1, the lines of body that hold value: where a finding is, without the finding.
func linesHolding(body, value []byte) []int {
	var lines []int
	for index, line := range bytes.Split(body, []byte("\n")) {
		if bytes.Contains(line, value) {
			lines = append(lines, index+1)
		}
	}
	return lines
}

// subtestOutcomes reads each subtest's result from verbose test output.
func subtestOutcomes(output []byte) map[string]string {
	outcomes := map[string]string{}
	for _, match := range subtestResult.FindAllSubmatch(output, -1) {
		outcomes[string(match[2])] = string(match[1])
	}
	return outcomes
}

// TestHarnessCredentialChild is the child run of TestHarnessWithholdsCredentials. It runs only in that test's
// container, where the planted values wait in /child.
func TestHarnessCredentialChild(t *testing.T) {
	dir := os.Getenv("CN_E2E_CREDENTIAL_CHILD")
	if dir == "" {
		t.Skip("child run of TestHarnessWithholdsCredentials")
	}
	data, err := os.ReadFile(filepath.Join(dir, "planted.json"))
	require(t, err)
	var planted plantedCredentials
	require(t, json.Unmarshal(data, &planted))
	canary, token := []byte(planted.Canary), []byte(planted.Token)
	s := &fullStack{t: t, record: &stackRecord{}}
	s.canary("planted credential", canary)
	problem := func(status int, code string) apiReply {
		return apiReply{method: http.MethodGet, path: "/api/v1/organizations/rc/enrollments", status: status, code: code,
			body: []byte(`{"code":"` + code + `","detail":"` + planted.Canary + `"}`), header: http.Header{}}
	}
	t.Run("role log", func(t *testing.T) {
		log := []byte(`{"level":"INFO","msg":"stored","component":"worker","value":"` + planted.Canary + `"}` + "\n")
		if leaks := s.leaksIn("worker log", log); len(leaks) > 0 {
			showOutput(t, "worker role log", log)
			t.Errorf("credentials leaked: %v", leaks)
		}
	})
	t.Run("agent output", func(t *testing.T) {
		run := &agentProcess{name: "node-a enrollment"}
		_, _ = run.output.Write([]byte("enrollment token " + planted.Canary + " rejected\n"))
		run.fingerprint(t)
	})
	t.Run("agent arguments", func(t *testing.T) {
		run := &agentProcess{name: "node-a enrollment"}
		run.checkProcessTable(t, []byte("/codename-agent\x00enroll\x00--token\x00"+planted.Canary+"\x00"), nil, canary)
	})
	t.Run("refusal with a credential", func(t *testing.T) {
		reply := problem(http.StatusNotFound, "E-RES-001")
		hidden(t, reply)
		s.scanReply(t, reply)
	})
	t.Run("issued credential", func(t *testing.T) {
		issued := []byte(planted.Issued)
		reply := apiReply{method: http.MethodPost, path: "/api/v1/organizations/rc/tokens", status: http.StatusCreated,
			body: []byte(`{"token":"` + planted.Issued + `"}`), header: http.Header{}}
		s.canary("issued credential", issued)
		s.scanReply(t, reply, issued)
	})
	t.Run("unexpected answer", func(t *testing.T) {
		reply := problem(http.StatusInternalServerError, "E-INT-001")
		allowed(t, reply, http.StatusOK)
		decode(t, reply, http.StatusOK, "read the enrollments", nil)
	})
	t.Run("root command output", func(t *testing.T) {
		(&fullStack{t: t}).expectPrinted("the key setup", []byte("master key "+planted.Canary+"\n"), "control-plane secret key files ready\n")
	})
	t.Run("unlisted token", func(t *testing.T) {
		showOutput(t, "api role log", []byte("issued "+planted.Token+"\n"))
		t.Errorf("unlisted: %s", redacted(token))
	})
	t.Run("control-plane observation", func(t *testing.T) {
		sink, err := os.OpenFile(filepath.Join(dir, "observations.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		require(t, err)
		defer func() { require(t, sink.Close()) }()
		h := &advisoryHarness{record: &advisoryRecord{Test: t.Name()}, sink: sink}
		h.secret("planted credential", canary)
		defer h.flush(t)
		h.observe(t, "owner", "read "+planted.Canary, problem(http.StatusNotFound, "E-RES-001"))
	})
	t.Run("error", func(t *testing.T) {
		require(t, fmt.Errorf("parse %s: %w", strconv.Quote(planted.Canary), os.ErrInvalid))
	})
}
