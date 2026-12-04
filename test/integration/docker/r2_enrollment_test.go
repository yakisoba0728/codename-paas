//go:build integration

package docker_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

// TestR2AgentEnrollmentCommand enrolls nodes with the shipped agent binary against the product gateway, signer and PostgreSQL.
func TestR2AgentEnrollmentCommand(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2(t)
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r2i-", UnixSocket: true})
	f := r2Setup(t, ctx, root, work.Digest{1})
	f.startRoles()
	daemon := newNode(t, ctx, labs[0], 0)
	socket := strings.TrimPrefix(daemon.engine.DaemonHost(), "unix://")

	node := f.enrollingNode("approved")
	registration, scope, token := f.mintEnrollmentToken()
	first := node.enroll(token)
	first.waitFor("is waiting for approval")
	first.assertTokenOutsideProcessTable(token)
	if code := first.interrupt(); code != 2 || !strings.Contains(first.output(), "enrollment was interrupted") {
		t.Fatalf("interrupted enrollment: exit %d: %s", code, first.output())
	}
	key := f.source(filepath.Join(node.dir, "node.key"))
	node.assertNotEnrolled()

	resumed := node.enroll(nil)
	resumed.waitFor("is waiting for approval")
	fingerprint := resumed.fingerprint()
	if fingerprint != first.fingerprint() || f.source(filepath.Join(node.dir, "node.key")) != key {
		t.Fatal("the rerun did not continue with the node key of the first run")
	}
	var pending bool
	f.query("SELECT phase='Pending' AND csr_fingerprint=$2 AND agent_id IS NULL FROM enrollments WHERE id=$1", &pending, registration.String(), fingerprint[:])
	if !pending {
		t.Fatal("the operator would not see the fingerprint that the node printed")
	}
	f.approveEnrollment(registration, scope, fingerprint)
	if code := resumed.exit(); code != 0 || !strings.Contains(resumed.output(), "enrolled as agent "+registration.String()) {
		t.Fatalf("approved enrollment: exit %d: %s", code, resumed.output())
	}
	pair := node.assertEnrolled(registration)
	public := sha256.Sum256(pair.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey))
	var issued bool
	f.query(`SELECT a.enrollment_generation=1 AND a.public_key_fingerprint=$2 AND a.revoked_at IS NULL AND e.agent_id=a.id
FROM agents a JOIN enrollments e ON (e.org_id,e.id)=(a.org_id,a.id) WHERE a.id=$1`, &issued, registration.String(), public[:])
	if !issued {
		t.Fatal("the signer did not register the node key")
	}
	t.Log("출시 codename-agent enroll: 7444 등록 -> 중단 -> 같은 키로 재개 -> 지문 승인 -> 인증서 수령")

	runtime := r2Config{"role": "workload", "runtime": "docker", "installationId": r2Installation,
		"targetId": r2Target, "agentId": registration.String(), "dockerSocket": socket}
	stop := f.runAgent(filepath.Join(node.dir, "session.json"), runtime, filepath.Join(node.dir, "agent.log"))
	f.wait("enrolled agent session", func() bool {
		var connected bool
		f.query("SELECT EXISTS (SELECT FROM agent_progress_checkpoints WHERE agent_id=$1 AND enrollment_generation=1)", &connected, registration.String())
		return connected
	})
	stop()
	t.Log("등록된 구성으로 codename-agent --gateway 시작 -> 7443 mTLS 세션과 signer 체크포인트")

	again := node.enroll(token)
	if code := again.exit(); code != 0 || again.output() != "already enrolled as agent "+registration.String()+"\n" {
		t.Fatalf("rerun on an enrolled node: exit %d: %s", code, again.output())
	}

	reused := f.enrollingNode("reused")
	spent := reused.enroll(token)
	if code := spent.exit(); code != 2 || !strings.Contains(spent.output(), "enrollment was refused") {
		t.Fatalf("spent token: exit %d: %s", code, spent.output())
	}
	reused.assertNotEnrolled()

	late := f.enrollingNode("late")
	lateRegistration, _, lateToken := f.mintEnrollmentToken()
	f.sql("UPDATE enrollments SET expires_at=statement_timestamp() WHERE id=$1", lateRegistration.String())
	expired := late.enroll(lateToken)
	if code := expired.exit(); code != 2 || !strings.Contains(expired.output(), "enrollment was refused") {
		t.Fatalf("expired token: exit %d: %s", code, expired.output())
	}
	late.assertNotEnrolled()

	denied, lapsed := f.enrollingNode("denied"), f.enrollingNode("lapsed")
	deniedRegistration, _, deniedToken := f.mintEnrollmentToken()
	lapsedRegistration, _, lapsedToken := f.mintEnrollmentToken()
	refusal, lapse := denied.enroll(deniedToken), lapsed.enroll(lapsedToken)
	refusal.waitFor("is waiting for approval")
	lapse.waitFor("is waiting for approval")
	f.sql("UPDATE enrollments SET phase='Denied' WHERE id=$1", deniedRegistration.String())
	f.sql("UPDATE enrollments SET expires_at=statement_timestamp() WHERE id=$1", lapsedRegistration.String())
	if code := refusal.exit(); code != 2 || !strings.Contains(refusal.output(), "enrollment was denied") {
		t.Fatalf("denied enrollment: exit %d: %s", code, refusal.output())
	}
	if code := lapse.exit(); code != 2 || !strings.Contains(lapse.output(), "enrollment expired") {
		t.Fatalf("lapsed enrollment: exit %d: %s", code, lapse.output())
	}
	denied.assertNotEnrolled()
	lapsed.assertNotEnrolled()
	var agents int
	f.query("SELECT count(*) FROM agents WHERE id=ANY($1::uuid[])", &agents,
		[]string{registration.String(), lateRegistration.String(), deniedRegistration.String(), lapsedRegistration.String()})
	if agents != 1 {
		t.Fatalf("%d agents were issued for one approval", agents)
	}
	t.Log("토큰 재사용·만료 토큰은 접수 거부, 운영자 거부와 요청 만료는 poll에서 종료. 인증서 0건")

	f.assertEnrollmentSecretsStayOnNode([]*r2EnrollingNode{node, reused, late, denied, lapsed}, token, lateToken, deniedToken, lapsedToken)
}

func (f *r2Fixture) mintEnrollmentToken() (work.ID, trust.EnrollmentScope, []byte) {
	f.t.Helper()
	registration := must((id.Random{}).New())
	scope := trust.EnrollmentScope{
		Target:          trust.Target{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org), TargetID: r2ID(r2Target), Kind: trust.Server},
		TrustGeneration: 1, Roles: []work.AgentRole{work.RoleWorkload},
	}
	tokens := must(signer.NewEnrollmentTokens(clock.Real{}, f.tokenKey))
	credential, mac, record, err := tokens.Mint(registration, scope)
	check(f.t, err)
	var token []byte
	check(f.t, credential.Reveal(func(raw []byte) error { token = bytes.Clone(raw); return nil }))
	f.seedEnrollmentToken(registration, mac, record.ExpiresAt)
	return registration, scope, token
}

type r2EnrollingNode struct {
	f    *r2Fixture
	dir  string
	runs []*r2EnrollmentRun
}

// enrollingNode lays out what an installer provides before enrollment: the pinned authority, the scope and private paths.
func (f *r2Fixture) enrollingNode(name string) *r2EnrollingNode {
	f.t.Helper()
	f.mkdir("enroll-"+name, 0o700)
	f.mkdir("enroll-"+name+"/state", 0o700)
	dir := filepath.Join(f.root, "enroll-"+name)
	public := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	session := r2Config{"InstallationID": r2Installation, "OrganizationID": r2Org, "TargetID": r2Target,
		"Certificate": filepath.Join(dir, "node.pem"), "Identity": filepath.Join(dir, "node.key"), "CA": filepath.Join(f.root, "ca.pem"),
		"CAFingerprint": f.caDigest.String(), "Journal": filepath.Join(dir, "journal.db"), "TrustGeneration": 1,
		"SigningKeyID": "work-test", "SigningPublicKey": hex.EncodeToString(public),
		"EnrollmentAddress": "https://" + f.enrollment, "ReturnDirectory": filepath.Join(dir, "state")}
	check(f.t, os.WriteFile(filepath.Join(dir, "session.json"), must(json.Marshal(session)), 0o600))
	return &r2EnrollingNode{f: f, dir: dir}
}

type r2EnrollmentRun struct {
	node    *r2EnrollingNode
	process *os.Process
	done    chan struct{}
	err     error
	log     string
}

func (n *r2EnrollingNode) enroll(token []byte) *r2EnrollmentRun {
	n.f.t.Helper()
	log := must(os.CreateTemp(n.dir, "enroll-*.log"))
	var input io.Reader
	if token != nil {
		input = bytes.NewReader(append(bytes.Clone(token), '\n'))
	}
	process, wait, err := execargv.StartProductFixtureEnrollment(n.f.ctx, filepath.Join(n.f.root, "codename-agent"),
		[]string{"CODENAME_AGENT_SESSION_CONFIG=" + filepath.Join(n.dir, "session.json")}, input, log)
	check(n.f.t, err)
	run := &r2EnrollmentRun{node: n, process: process, done: make(chan struct{}), log: log.Name()}
	go func() {
		run.err = wait()
		_ = log.Close()
		close(run.done)
	}()
	n.f.t.Cleanup(func() { _ = process.Kill() })
	n.runs = append(n.runs, run)
	return run
}

func (r *r2EnrollmentRun) output() string { return r.node.f.source(r.log) }

// r2EnrollmentPatience covers one full window of the listener's request limit and the command's retry after it.
const r2EnrollmentPatience = 90 * time.Second

func (r *r2EnrollmentRun) waitFor(text string) {
	r.node.f.t.Helper()
	deadline := time.After(r2EnrollmentPatience)
	for !strings.Contains(r.output(), text) {
		select {
		case <-time.After(100 * time.Millisecond):
			continue
		case <-r.done:
		case <-deadline:
		case <-r.node.f.ctx.Done():
		}
		if !strings.Contains(r.output(), text) {
			r.node.f.t.Fatalf("enrollment output lacks %q: %s", text, r.output())
		}
	}
}

func (r *r2EnrollmentRun) exit() int {
	r.node.f.t.Helper()
	select {
	case <-r.done:
	case <-time.After(r2EnrollmentPatience):
		r.node.f.t.Fatalf("the enrollment command did not finish: %s", r.output())
	}
	requireR2AgentCoverage(r.node.f.t, r.process)
	var exited interface{ ExitCode() int }
	if r.err != nil && !errors.As(r.err, &exited) {
		r.node.f.t.Fatal(r.err)
	}
	if r.err == nil {
		return 0
	}
	return exited.ExitCode()
}

func (r *r2EnrollmentRun) interrupt() int {
	r.node.f.t.Helper()
	check(r.node.f.t, r.process.Signal(os.Interrupt))
	return r.exit()
}

var r2Fingerprint = regexp.MustCompile(`(?m)^enrollment fingerprint sha256:([0-9a-f]{64})$`)

func (r *r2EnrollmentRun) fingerprint() work.Digest {
	r.node.f.t.Helper()
	match := r2Fingerprint.FindStringSubmatch(r.output())
	if match == nil {
		r.node.f.t.Fatalf("no fingerprint for the operator: %s", r.output())
	}
	return work.Digest(must(hex.DecodeString(match[1])))
}

// The token must reach the command on standard input only, so neither its arguments nor its environment show it.
func (r *r2EnrollmentRun) assertTokenOutsideProcessTable(token []byte) {
	r.node.f.t.Helper()
	arguments := must(os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", r.process.Pid)))
	environment := must(os.ReadFile(fmt.Sprintf("/proc/%d/environ", r.process.Pid)))
	if string(arguments) != filepath.Join(r.node.f.root, "codename-agent")+"\x00enroll\x00" || bytes.Contains(environment, token) ||
		!bytes.Contains(environment, []byte("CODENAME_AGENT_SESSION_CONFIG=")) {
		r.node.f.t.Fatalf("enrollment process arguments %q", arguments)
	}
}

func (n *r2EnrollingNode) assertNotEnrolled() {
	n.f.t.Helper()
	var session map[string]any
	check(n.f.t, json.Unmarshal([]byte(n.f.source(filepath.Join(n.dir, "session.json"))), &session))
	if _, err := os.Lstat(filepath.Join(n.dir, "node.pem")); !errors.Is(err, fs.ErrNotExist) || session["AgentID"] != nil {
		n.f.t.Fatalf("an unapproved node holds an identity: %v", session)
	}
}

func (n *r2EnrollingNode) assertEnrolled(agent work.ID) tls.Certificate {
	n.f.t.Helper()
	return n.assertEnrolledOnTarget(agent, r2Target)
}

func (n *r2EnrollingNode) assertEnrolledOnTarget(agent work.ID, target string) tls.Certificate {
	n.f.t.Helper()
	var session map[string]any
	check(n.f.t, json.Unmarshal([]byte(n.f.source(filepath.Join(n.dir, "session.json"))), &session))
	pair := must(tls.LoadX509KeyPair(filepath.Join(n.dir, "node.pem"), filepath.Join(n.dir, "node.key")))
	uri := fmt.Sprintf("urn:codename:node:%s:%s:%s:%s:1:1", r2Installation, r2Org, agent, target)
	if session["AgentID"] != agent.String() || session["EnrollmentGeneration"] != float64(1) || len(pair.Certificate) != 2 ||
		sha256.Sum256(pair.Certificate[1]) != n.f.caDigest || len(pair.Leaf.URIs) != 1 || pair.Leaf.URIs[0].String() != uri {
		n.f.t.Fatalf("enrolled identity is incomplete: %v", session)
	}
	return pair
}

// assertEnrollmentSecretsStayOnNode looks for the tokens and both private keys in every output, log and audit row.
func (f *r2Fixture) assertEnrollmentSecretsStayOnNode(nodes []*r2EnrollingNode, tokens ...[]byte) {
	f.t.Helper()
	secrets := map[string][]byte{}
	for i, token := range tokens {
		secrets[fmt.Sprintf("token %d", i)] = token
		var stored int
		f.query(`SELECT count(*) FROM (SELECT to_jsonb(e)::text AS body FROM enrollments e UNION ALL
SELECT to_jsonb(a)::text FROM installation_audit a UNION ALL SELECT to_jsonb(a)::text FROM audit_events a) row
WHERE position($1 in body) > 0`, &stored, string(token))
		if stored != 0 {
			f.t.Fatalf("token %d is stored in %d rows", i, stored)
		}
	}
	private := map[string][]byte{}
	for _, node := range nodes {
		name := filepath.Base(node.dir)
		block := must(os.ReadFile(filepath.Join(node.dir, "node.key")))
		der := block[bytes.IndexByte(block, '\n')+1 : bytes.Index(block, []byte("\n-----END"))]
		seed := must(x509.ParsePKCS8PrivateKey(must(base64.StdEncoding.DecodeString(string(der))))).(ed25519.PrivateKey).Seed()
		var state struct{ SealingKey []byte }
		check(f.t, json.Unmarshal([]byte(f.source(filepath.Join(node.dir, "state", "enrollment.json"))), &state))
		if len(state.SealingKey) != 32 {
			f.t.Fatalf("%s holds no sealing key", name)
		}
		private[name+" identity key"], private[name+" identity seed"] = der, []byte(base64.StdEncoding.EncodeToString(seed))
		private[name+" identity seed hex"] = []byte(hex.EncodeToString(seed))
		private[name+" sealing key"] = []byte(base64.StdEncoding.EncodeToString(state.SealingKey))
		private[name+" sealing key hex"] = []byte(hex.EncodeToString(state.SealingKey))
	}
	scan := func(where string, body []byte, own string) {
		for name, secret := range secrets {
			if bytes.Contains(body, secret) {
				f.t.Fatalf("%s reached %s", name, where)
			}
		}
		for name, secret := range private {
			if !strings.HasPrefix(name, own) && bytes.Contains(body, secret) {
				f.t.Fatalf("%s reached %s", name, where)
			}
		}
	}
	for role, container := range f.roles {
		scan(role+" log", []byte(f.docker("logs", container)), "\x00")
	}
	check(f.t, filepath.WalkDir(f.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !entry.Type().IsRegular() {
			return err
		}
		info := must(entry.Info())
		if info.Size() > 4<<20 || info.Mode().Perm()&0o400 == 0 {
			return nil
		}
		body, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		own, written := "\x00", false
		switch filepath.Base(path) {
		case "node.key":
			own, written = filepath.Base(filepath.Dir(path))+" identity", true
		case "enrollment.json":
			own, written = filepath.Base(filepath.Dir(filepath.Dir(path)))+" sealing", true
		case "node.pem", "session.json":
			written = strings.HasPrefix(filepath.Base(filepath.Dir(path)), "enroll-")
		}
		scan(path, body, own)
		if written && info.Mode().Perm() != 0o600 {
			f.t.Fatalf("%s has mode %v", path, info.Mode().Perm())
		}
		return err
	}))
	f.t.Logf("토큰 %d개와 노드 %d개의 신원·봉인 개인 키: 명령 출력, 에이전트·CP 역할 로그, 감사·등록 행, 다른 파일에서 0건", len(tokens), len(nodes))
}
