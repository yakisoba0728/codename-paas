//go:build linux && integration

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

// Nodes of the stack are DinD daemons. A node enrolls with the shipped agent's enrollment command and the token the
// owner issued over REST, waits until the owner approves the fingerprint it printed, and then holds its session with
// the stack's gateway on its daemon, as an installed node does.

// enrollmentPatience covers the agent's 10-second approval poll and its own retries after the enrollment listener's
// per-address limit, which add up to a minute when several nodes enroll from one address.
const enrollmentPatience = 2 * time.Minute

var enrollmentFingerprint = regexp.MustCompile(`(?m)^enrollment fingerprint sha256:([0-9a-f]{64})$`)

// stackNode is one node of the installation: its daemon, the server and target it was registered as, the agent it
// enrolled as and the files an installer lays out for the agent.
type stackNode struct {
	s      *fullStack
	name   string
	daemon testkit.DinDNode
	org    string
	server work.ID
	target work.ID
	// agent is the ID of the enrollment the node's token was issued for, which becomes the agent's ID.
	agent work.ID
	// token is the enrollment token the node was handed.
	token []byte
	dir   string
	// session is the agent process that holds the node's session once it enrolled.
	session *agentProcess
}

// daemons starts the stack's DinD daemons on first use. Each daemon has a private network and a Unix socket for the
// node's agent.
func (s *fullStack) daemons() []testkit.DinDNode {
	s.t.Helper()
	if s.dind == nil {
		_, s.dind = testkit.DinDWithOptions(s.t, testkit.DinDOptions{Prefix: "cn-e2e-node-", UnixSocket: true})
	}
	return s.dind
}

// listedResource is the part of a listed resource the fixture looks up.
type listedResource struct {
	Metadata struct {
		UID  string `json:"uid"`
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		ServerRef string `json:"serverRef"`
	} `json:"spec"`
}

// listed returns the first page of one of the owner's collections.
func (s *fullStack) listed(t *testing.T, path string) []listedResource {
	t.Helper()
	var page struct {
		Items []listedResource `json:"items"`
	}
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "list "+path, &page)
	return page.Items
}

func parseID(t *testing.T, value string) work.ID {
	t.Helper()
	parsed, err := work.ParseID(value)
	require(t, err)
	return parsed
}

// addServer registers a Docker server over REST and returns its UID and the UID of the target its enrollments name.
func (s *fullStack) addServer(t *testing.T, name, role string) (registered, target work.ID) {
	t.Helper()
	return s.addServerAt(t, name, role, "")
}

func (s *fullStack) addServerAt(t *testing.T, name, role, privateAddress string) (registered, target work.ID) {
	t.Helper()
	org := "/api/v1/organizations/" + s.org
	plan := newServerPlan(name)
	spec := plan["spec"].(map[string]any)
	spec["roles"] = []string{role}
	if privateAddress != "" {
		spec["network"].(map[string]any)["privateAddress"] = privateAddress
	}
	decode(t, s.apply(t, s.plan(t, org+"/servers/plan", plan)), http.StatusAccepted, "apply the server plan", nil)
	for _, item := range s.listed(t, org+"/servers") {
		if item.Metadata.Name == name {
			registered = parseID(t, item.Metadata.UID)
		}
	}
	if registered == (work.ID{}) {
		t.Fatalf("the applied server %s is not listed", name)
	}
	for _, item := range s.listed(t, org+"/targets") {
		if item.Spec.ServerRef == registered.String() {
			target = parseID(t, item.Metadata.UID)
		}
	}
	if target == (work.ID{}) {
		t.Fatalf("no target lists the server %s", registered)
	}
	return registered, target
}

// stepUp returns the owner's one-use proof for an operation of the owner's organization, bound to target when the
// operation decides one, and keeps the proof as a canary.
func (s *fullStack) stepUp(t *testing.T, operation string, target work.ID, digest work.Digest) string {
	t.Helper()
	proof := s.api.stepUpFor(t, s.owner.session, s.owner.totp, operation, s.org, work.ID{}, target, digest)
	s.canary("step-up proof", []byte(proof))
	return proof
}

// canary keeps a credential the fixture handled, which no role log, agent output, stored row or reply may carry, and
// lists it with its kind for the harness's output.
func (s *fullStack) canary(kind string, secret []byte) {
	s.record.mu.Lock()
	s.record.canaries = append(s.record.canaries, bytes.Clone(secret))
	s.record.mu.Unlock()
	runSecrets.keep(kind, secret)
}

// enrollmentGrant is what the owner hands the installer of one node: the one-time token, the address to enroll at and
// the fingerprint of the node CA, as the API returns them with the token.
type enrollmentGrant struct {
	enrollment work.ID
	role       string
	token      []byte
	address    string
	// ca is the hex SHA-256 of the node CA's DER, without the algorithm prefix.
	ca string
}

// grantEnrollment issues a one-time enrollment token for a server role with the owner's step-up.
func (s *fullStack) grantEnrollment(t *testing.T, registered work.ID, role string) enrollmentGrant {
	t.Helper()
	kind := "Server"
	if role == "cluster-connector" {
		kind = "Cluster"
	}
	body := map[string]any{"kind": "enrollment", "targetRef": map[string]string{"kind": kind, "uid": registered.String()},
		"roles": []string{role}}
	proof := s.stepUp(t, "createToken", work.ID{}, requestDigest(t, body))
	var issued struct {
		Token         string `json:"token"`
		EnrollmentURL string `json:"enrollmentURL"`
		CAFingerprint string `json:"caFingerprint"`
		Metadata      struct {
			UID  string `json:"uid"`
			Kind string `json:"kind"`
		} `json:"metadata"`
	}
	reply := s.api.call(t, http.MethodPost, "/api/v1/organizations/"+s.org+"/tokens", s.owner.session, body, idempotentWith(proof))
	decode(t, reply, http.StatusCreated, "issue an enrollment token", &issued)
	s.canary("enrollment token", []byte(issued.Token))
	// The reply issues the token: it may carry that credential and no other.
	s.scanReply(t, reply, []byte(issued.Token))
	if !strings.HasPrefix(issued.Token, "cdn_et_") || issued.Metadata.Kind != "enrollment" ||
		issued.EnrollmentURL != "https://"+s.enrollment() || issued.CAFingerprint != "sha256:"+s.nodeCAFingerprint().String() {
		t.Fatalf("enrollment token metadata: kind %q, address %q, CA %q", issued.Metadata.Kind, issued.EnrollmentURL, issued.CAFingerprint)
	}
	return enrollmentGrant{enrollment: parseID(t, issued.Metadata.UID), role: role, token: []byte(issued.Token), address: issued.EnrollmentURL,
		ca: strings.TrimPrefix(issued.CAFingerprint, "sha256:")}
}

// layoutNode writes what an installer provides on a node before enrollment: the node CA, the pinned work signing key,
// the node's installation, organization and target, its private paths and the enrollment address of its grant.
func (s *fullStack) layoutNode(t *testing.T, name string, daemon testkit.DinDNode, org string, registered, target work.ID,
	grant enrollmentGrant) *stackNode {
	t.Helper()
	dir := filepath.Join(s.dir, "nodes", name)
	require(t, os.MkdirAll(filepath.Join(dir, "state"), 0o700))
	require(t, os.WriteFile(filepath.Join(dir, "ca.pem"), pemBlock("CERTIFICATE", s.nodeCA), 0o644))
	session := map[string]any{"Role": grant.role, "InstallationID": s.installation.String(), "OrganizationID": org, "TargetID": target.String(),
		"Certificate": filepath.Join(dir, "node.pem"), "Identity": filepath.Join(dir, "node.key"), "CA": filepath.Join(dir, "ca.pem"),
		"CAFingerprint": grant.ca, "Journal": filepath.Join(dir, "journal.db"), "TrustGeneration": 1,
		"SigningKeyID": stackSigningKey, "SigningPublicKey": hex.EncodeToString(s.workKey),
		"EnrollmentAddress": grant.address, "ReturnDirectory": filepath.Join(dir, "state")}
	encoded, err := json.Marshal(session)
	require(t, err)
	require(t, os.WriteFile(filepath.Join(dir, "session.json"), encoded, 0o600))
	return &stackNode{s: s, name: name, daemon: daemon, org: org, server: registered, target: target, agent: grant.enrollment,
		token: grant.token, dir: dir}
}

// sessionEnvironment names the node's session configuration, which enrollment completes and the session reads.
func (n *stackNode) sessionEnvironment() []string {
	return []string{"CODENAME_AGENT_SESSION_CONFIG=" + filepath.Join(n.dir, "session.json")}
}

// enroll runs the shipped agent's enrollment command on the node. It is the one place that knows the command's form,
// which a design decision may still change: no arguments, the session configuration named in the environment and the
// token on standard input only.
func (n *stackNode) enroll(t *testing.T, token []byte) *agentProcess {
	t.Helper()
	input := bytes.NewReader(append(bytes.Clone(token), '\n'))
	return n.s.startAgent(t, n.name+" enrollment", func(output io.Writer) (*os.Process, func() error, error) {
		return execargv.StartProductFixtureEnrollment(n.s.ctx, n.s.binary("codename-agent"), n.sessionEnvironment(), input, output)
	})
}

// enrollmentState is the owner's view of an enrollment.
type enrollmentState struct {
	Fingerprint string `json:"fingerprint"`
	Phase       string `json:"phase"`
	Generation  int64  `json:"generation"`
}

func (n *stackNode) enrollmentPath() string {
	return "/api/v1/organizations/" + n.org + "/enrollments/" + n.agent.String()
}

// approve approves the node's pending enrollment over REST with the fingerprint the node printed, after comparing it
// with the one the API shows, as the operator does.
func (n *stackNode) approve(t *testing.T, fingerprint work.Digest) {
	t.Helper()
	s := n.s
	var state enrollmentState
	decode(t, s.api.call(t, http.MethodGet, n.enrollmentPath(), s.owner.session, nil, nil), http.StatusOK, "pending enrollment", &state)
	if state.Phase != "Pending" || state.Fingerprint != "sha256:"+fingerprint.String() {
		t.Fatalf("enrollment %s is %s with key %s, want Pending with the key the node printed %s", n.agent, state.Phase,
			state.Fingerprint, fingerprint)
	}
	body := server.EnrollmentApprovalInput{Fingerprint: "sha256:" + fingerprint.String(), BaseGeneration: state.Generation}
	proof := s.stepUp(t, "approveEnrollment", n.agent, trust.EnrollmentApprovalDigest(n.agent, parseID(t, n.org), fingerprint, work.ID{}))
	decode(t, s.api.call(t, http.MethodPost, n.enrollmentPath()+"/approve", s.owner.session, body, idempotentWith(proof)),
		http.StatusOK, "approve the enrollment", &state)
	if state.Phase != "Approved" {
		t.Fatalf("approved enrollment %s is %s", n.agent, state.Phase)
	}
}

// enrollNode registers a server, issues its enrollment token, enrolls a node on daemon with the shipped agent,
// approves it and starts its session.
func (s *fullStack) enrollNode(t *testing.T, name string, daemon testkit.DinDNode) *stackNode {
	t.Helper()
	node := s.registerNode(t, name, daemon, "workload")
	node.connect(t)
	return node
}

func (s *fullStack) registerNode(t *testing.T, name string, daemon testkit.DinDNode, role string) *stackNode {
	t.Helper()
	return s.registerNodeAt(t, name, daemon, role, "")
}

func (s *fullStack) registerNodeAt(t *testing.T, name string, daemon testkit.DinDNode, role, privateAddress string) *stackNode {
	t.Helper()
	registered, target := s.addServerAt(t, name, role, privateAddress)
	grant := s.grantEnrollment(t, registered, role)
	node := s.layoutNode(t, name, daemon, s.org, registered, target, grant)
	run := node.enroll(t, grant.token)
	run.waitFor(t, "is waiting for approval")
	run.tokenOutsideProcessTable(t, grant.token)
	node.approve(t, run.fingerprint(t))
	if code := run.exit(t); code != 0 || !bytes.Contains(run.text(), []byte("enrolled as agent "+node.agent.String())) {
		t.Fatalf("approved enrollment: exit %d: %s", code, redacted(run.text()))
	}
	return node
}

// identity is the node's enrolled identity: the agent ID and enrollment generation the enrollment wrote to the session
// configuration, and the certificate it installed.
func (n *stackNode) identity(t *testing.T) (map[string]any, tls.Certificate) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(n.dir, "session.json"))
	require(t, err)
	var session map[string]any
	require(t, json.Unmarshal(data, &session))
	pair, err := tls.LoadX509KeyPair(filepath.Join(n.dir, "node.pem"), filepath.Join(n.dir, "node.key"))
	require(t, err)
	return session, pair
}

// connect starts the node's session with the shipped agent on the node's Docker engine and waits until the control
// plane holds the session's first progress checkpoint.
func (n *stackNode) connect(t *testing.T) {
	t.Helper()
	n.startWorkload(t)
	n.waitFirstCheckpoint(t)
}

func (n *stackNode) startWorkload(t *testing.T) {
	t.Helper()
	n.launchSession(t, n.workloadConfig(t), n.sessionEnvironment())
}

func (n *stackNode) workloadConfig(t *testing.T) map[string]any {
	t.Helper()
	s := n.s
	engine, err := n.daemon.NewClient()
	require(t, err)
	socket := strings.TrimPrefix(engine.DaemonHost(), "unix://")
	require(t, engine.Close())
	return map[string]any{"role": "workload", "runtime": "docker", "installationId": s.installation.String(),
		"targetId": n.target.String(), "agentId": n.agent.String(), "dockerSocket": socket}
}

func (n *stackNode) startSession(t *testing.T, config map[string]any, env []string) {
	t.Helper()
	n.launchSession(t, config, env)
	n.waitFirstCheckpoint(t)
}

func (n *stackNode) launchSession(t *testing.T, config map[string]any, env []string) {
	t.Helper()
	s := n.s
	runtime, err := json.Marshal(config)
	require(t, err)
	env = append(env, "CODENAME_AGENT_RUNTIME_CONFIG_JSON="+string(runtime))
	n.session = s.startAgent(t, n.name+" session", func(output io.Writer) (*os.Process, func() error, error) {
		return execargv.StartProductFixtureAgent(s.ctx, s.binary("codename-agent"), "https://"+s.gateway(), env, output)
	})
}

func (n *stackNode) waitFirstCheckpoint(t *testing.T) {
	t.Helper()
	n.session.until(t, "the first session checkpoint of "+n.name, func() bool { return n.checkpoints(t) > 0 })
}

// checkpoints counts the progress checkpoints the control plane holds for the node's agent in its first enrollment.
func (n *stackNode) checkpoints(t *testing.T) int {
	t.Helper()
	var count int
	require(t, n.s.admin.QueryRow(n.s.ctx, `SELECT count(*) FROM codename.agent_progress_checkpoints
WHERE org_id=$1 AND agent_id=$2 AND enrollment_generation=1`, n.org, n.agent.String()).Scan(&count))
	return count
}

// engineState lists what the node's Docker engine holds.
func (n *stackNode) engineState(t *testing.T) []string {
	t.Helper()
	return n.s.daemonState(t, n.daemon)
}

// daemonState lists what a daemon holds: each container with its image and state, the networks, the volumes and the
// images. Two equal lists mean nothing was run, created or pulled on the node in between.
func (s *fullStack) daemonState(t *testing.T, daemon testkit.DinDNode) []string {
	t.Helper()
	engine, err := daemon.NewClient()
	require(t, err)
	defer func() { _ = engine.Close() }()
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()
	containers, err := engine.ContainerList(ctx, client.ContainerListOptions{All: true})
	require(t, err)
	networks, err := engine.NetworkList(ctx, client.NetworkListOptions{})
	require(t, err)
	volumes, err := engine.VolumeList(ctx, client.VolumeListOptions{})
	require(t, err)
	images, err := engine.ImageList(ctx, client.ImageListOptions{All: true})
	require(t, err)
	var state []string
	for _, item := range containers.Items {
		state = append(state, fmt.Sprintf("container %s %s %s", item.ID, item.Image, item.State))
	}
	for _, item := range networks.Items {
		state = append(state, "network "+item.ID+" "+item.Name)
	}
	for _, item := range volumes.Items {
		state = append(state, "volume "+item.Name)
	}
	for _, item := range images.Items {
		state = append(state, "image "+item.ID)
	}
	slices.Sort(state)
	return state
}

// agentProcess is one run of the shipped agent and its combined output.
type agentProcess struct {
	name    string
	process *os.Process
	output  apiLogs
	done    chan struct{}
	err     error
}

// startAgent starts one run of the shipped agent. The run belongs to the stack: it is stopped, and its output shown on
// failure, when the stack's test ends.
func (s *fullStack) startAgent(t *testing.T, name string, start func(io.Writer) (*os.Process, func() error, error)) *agentProcess {
	t.Helper()
	run := &agentProcess{name: name, done: make(chan struct{})}
	process, wait, err := start(&run.output)
	require(t, err)
	run.process = process
	go func() {
		run.err = wait()
		close(run.done)
	}()
	s.record.mu.Lock()
	s.record.agents = append(s.record.agents, run)
	s.record.mu.Unlock()
	s.t.Cleanup(func() {
		run.stop()
		if s.t.Failed() {
			showOutput(s.t, name+" output", run.text())
		}
	})
	return run
}

func (r *agentProcess) text() []byte { return r.output.text() }

func (r *agentProcess) running() bool {
	select {
	case <-r.done:
		return false
	default:
		return true
	}
}

// until polls a condition while the process runs. It fails when the process ends or the enrollment patience runs out
// first.
func (r *agentProcess) until(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.NewTimer(enrollmentPatience)
	defer deadline.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for !done() {
		select {
		case <-tick.C:
		case <-r.done:
			if !done() {
				t.Fatalf("waiting for %s: %s ended: %v: %s", what, r.name, r.err, redacted(r.text()))
			}
			return
		case <-deadline.C:
			t.Fatalf("waiting for %s: not reached in %s: %s", what, enrollmentPatience, redacted(r.text()))
		case <-t.Context().Done():
			t.Fatalf("waiting for %s: %v", what, t.Context().Err())
		}
	}
}

// waitFor waits until the process wrote text.
func (r *agentProcess) waitFor(t *testing.T, text string) {
	t.Helper()
	r.until(t, fmt.Sprintf("%q from %s", text, r.name), func() bool { return bytes.Contains(r.text(), []byte(text)) })
}

// exit waits for the process to end and returns its exit code.
func (r *agentProcess) exit(t *testing.T) int {
	t.Helper()
	timer := time.NewTimer(enrollmentPatience)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
		t.Fatalf("%s did not finish: %s", r.name, redacted(r.text()))
	}
	if r.err == nil {
		return 0
	}
	var exited interface{ ExitCode() int }
	if !errors.As(r.err, &exited) {
		t.Fatalf("%s: %v", r.name, r.err)
	}
	return exited.ExitCode()
}

// stop interrupts the process the way its unit stops it and waits for it to end.
func (r *agentProcess) stop() {
	if !r.running() {
		return
	}
	_ = r.process.Signal(os.Interrupt)
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-r.done:
	case <-timer.C:
		_ = r.process.Kill()
		<-r.done
	}
}

// fingerprint is the CSR fingerprint the enrollment command printed for the operator.
func (r *agentProcess) fingerprint(t *testing.T) work.Digest {
	t.Helper()
	match := enrollmentFingerprint.FindSubmatch(r.text())
	if match == nil {
		t.Fatalf("%s printed no fingerprint: %s", r.name, redacted(r.text()))
	}
	var digest work.Digest
	if _, err := hex.Decode(digest[:], match[1]); err != nil {
		t.Fatal(err)
	}
	return digest
}

// tokenOutsideProcessTable requires that the token reached the command on standard input only: neither its arguments
// nor its environment show it.
func (r *agentProcess) tokenOutsideProcessTable(t *testing.T, token []byte) {
	t.Helper()
	arguments, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", r.process.Pid))
	require(t, err)
	environment, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", r.process.Pid))
	require(t, err)
	r.checkProcessTable(t, arguments, environment, token)
}

// checkProcessTable requires the arguments of the enrollment command and that neither they nor the environment carry
// the token. A failure names where the token showed, never the arguments or the environment themselves.
func (r *agentProcess) checkProcessTable(t *testing.T, arguments, environment, token []byte) {
	t.Helper()
	var where []string
	if bytes.Contains(arguments, token) {
		where = append(where, "arguments")
	}
	if bytes.Contains(environment, token) {
		where = append(where, "environment")
	}
	if len(where) > 0 {
		t.Fatalf("%s carries the enrollment token in its %s", r.name, strings.Join(where, " and "))
	}
	if !bytes.HasSuffix(arguments, []byte("/codename-agent\x00enroll\x00")) {
		t.Fatalf("%s runs with %d arguments, not as the shipped agent's enroll command: %s", r.name,
			bytes.Count(arguments, []byte{0}), redacted(bytes.ReplaceAll(arguments, []byte{0}, []byte{' '})))
	}
}

// issuance counts what the control plane issued to nodes, installation-wide: agents, their certificates, work signing
// intents and signed envelopes, and work receipts.
func (s *fullStack) issuance(t *testing.T) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, table := range []string{"agents", "agent_certificates", "step_signing_intents", "signed_envelopes", "work_receipts"} {
		var count int
		require(t, s.admin.QueryRow(s.ctx, "SELECT count(*) FROM codename."+table).Scan(&count))
		counts[table] = count
	}
	return counts
}

// credentials are the credentials no role log, agent output, stored row or reply may carry: the canaries and the
// owner's.
func (s *fullStack) credentials() [][]byte {
	s.record.mu.Lock()
	defer s.record.mu.Unlock()
	return append(slices.Clone(s.record.canaries), s.owner.secrets()...)
}

// leaksIn names each credential that body, read from where, carries: by its label, never by its value.
func (s *fullStack) leaksIn(where string, body []byte) []string {
	var leaks []string
	for _, secret := range s.credentials() {
		if len(secret) > 0 && bytes.Contains(body, secret) {
			leaks = append(leaks, runSecrets.label(secret)+" in "+where)
		}
	}
	return leaks
}

// leakedCanaries names where a credential the fixture handled shows up: in a role log, an agent's output, or a stored
// enrollment or audit row.
func (s *fullStack) leakedCanaries(t *testing.T) []string {
	t.Helper()
	secrets := s.credentials()
	s.record.mu.Lock()
	agents := slices.Clone(s.record.agents)
	s.record.mu.Unlock()
	var leaks []string
	for _, role := range []string{"signer", "worker", "gateway", "api"} {
		leaks = append(leaks, s.leaksIn(role+" log", s.logs(role))...)
	}
	for _, run := range agents {
		leaks = append(leaks, s.leaksIn(run.name+" output", run.text())...)
	}
	for _, secret := range secrets {
		var stored int
		require(t, s.admin.QueryRow(s.ctx, `SELECT count(*) FROM (SELECT to_jsonb(e)::text AS body FROM codename.enrollments e
UNION ALL SELECT to_jsonb(a)::text FROM codename.installation_audit a UNION ALL SELECT to_jsonb(a)::text FROM codename.audit_events a) row
WHERE position($1 in body) > 0`, string(secret)).Scan(&stored))
		if len(secret) > 0 && stored > 0 {
			leaks = append(leaks, fmt.Sprintf("%s in %d stored rows", runSecrets.label(secret), stored))
		}
	}
	return leaks
}

// TestStackEnrollsANode checks the node half of the fixture the runtime suites share: the owner registers a server and
// issues its one-time enrollment token over REST, the shipped agent enrolls with it and waits, the owner approves the
// fingerprint the node printed, and the agent then holds its session with the gateway on the node's Docker engine.
func TestStackEnrollsANode(t *testing.T) {
	s := startFullStack(t)
	node := s.enrollNode(t, "node-a", s.daemons()[0])
	session, pair := node.identity(t)
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:1:1", s.installation, s.org, node.agent, node.target)
	if session["AgentID"] != node.agent.String() || session["EnrollmentGeneration"] != float64(1) || len(pair.Certificate) != 2 ||
		sha256.Sum256(pair.Certificate[1]) != s.nodeCAFingerprint() || len(pair.Leaf.URIs) != 1 || pair.Leaf.URIs[0].String() != uri {
		t.Fatalf("enrolled identity is incomplete: %v", session)
	}
	var agent struct {
		Status struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"status"`
		Spec struct {
			TargetRef struct {
				UID string `json:"uid"`
			} `json:"targetRef"`
		} `json:"spec"`
	}
	decode(t, s.api.call(t, http.MethodGet, "/api/v1/organizations/"+s.org+"/agents/"+node.agent.String(), s.owner.session, nil, nil),
		http.StatusOK, "the enrolled agent", &agent)
	if agent.Spec.TargetRef.UID != node.server.String() {
		t.Errorf("the agent names server %s, want %s", agent.Spec.TargetRef.UID, node.server)
	}
	if issued := s.issuance(t); issued["agents"] != 1 || issued["agent_certificates"] != 1 {
		t.Errorf("issued to nodes: %v, want one agent with one certificate", issued)
	}
	if !node.session.running() {
		t.Fatalf("the session ended: %s", redacted(node.session.text()))
	}
	if leaks := s.leakedCanaries(t); len(leaks) > 0 {
		t.Errorf("credentials leaked: %v", leaks)
	}
	t.Logf("node %s: server %s, target %s, agent %s; engine holds %d objects", node.name, node.server, node.target, node.agent,
		len(node.engineState(t)))
}

func TestStackEnrollsABuilder(t *testing.T) {
	s := startFullStack(t)
	_, daemons := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-e2e-build-", UnixSocket: true, Standalone: true})
	daemon := daemons[0]
	// The builder's startup check requires both pinned images on its engine and never pulls them.
	require(t, daemon.LoadPinnedImage(t.Context(), buildkit.NetworkImage))
	require(t, daemon.LoadPinnedImage(t.Context(), buildkit.Image))
	node := s.registerNode(t, "builder-a", daemon, "builder")
	engine, err := daemon.NewClient()
	require(t, err)
	socket := strings.TrimPrefix(engine.DaemonHost(), "unix://")
	require(t, engine.Close())
	artifacts := filepath.Join(node.dir, "artifacts")
	require(t, os.Mkdir(artifacts, 0o700))
	node.startSession(t, map[string]any{
		"role": "builder", "runtime": "docker", "installationId": s.installation.String(),
		"targetId": node.target.String(), "dockerSocket": socket, "enrollmentFile": filepath.Join(node.dir, "session.json"),
		"builder": map[string]any{"dockerPath": "/usr/bin/docker", "artifactDir": artifacts,
			"egress": map[string]any{"dns": "1.1.1.1", "protected": []string{"127.0.0.0/8", "203.0.113.0/24"}}},
	}, nil)
	var roles []string
	require(t, s.admin.QueryRow(s.ctx, `SELECT approved_roles::text[] FROM codename.agents WHERE org_id=$1 AND id=$2`,
		s.org, node.agent.String()).Scan(&roles))
	if !slices.Equal(roles, []string{"builder"}) {
		t.Fatalf("the enrolled agent has roles %v", roles)
	}
}
