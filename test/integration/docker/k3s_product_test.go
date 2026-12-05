//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	client "k8s.io/client-go/kubernetes"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/adapters/pki"
	agentboot "github.com/codename-dev/codename/internal/agent/bootstrap"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

const (
	k3sTarget     = "00000000-0000-4000-8000-0000000001c1"
	k3sAgent      = "00000000-0000-4000-8000-0000000001c2"
	k3sService    = "00000000-0000-4000-8000-0000000001c4"
	k3sPlacement  = "00000000-0000-4000-8000-0000000001c5"
	k3sRegistry   = "00000000-0000-4000-8000-0000000001c6"
	k3sArtifact   = "00000000-0000-4000-8000-0000000001c7"
	k3sApp        = "00000000-0000-4000-8000-0000000001d0"
	k3sRepository = "docker.io/traefik/whoami"
	k3sImage      = "200689790a0a0ea48ca45992e0450bc26ccab5307375b41c84dfc4f2475937ab"
	k3sRevision   = "codename.example/revision"
)

// k3sRelease is one approved deployment of the cluster application.
type k3sRelease struct {
	plan, operation, revision, outbox string
	generation                        int
}

// k3sStage is what one signed connector work says about the stable Service.
type k3sStage struct {
	action             string
	stage              runtime.KubernetesRevisionStage
	revision, expected string
}

type k3sLab struct {
	*r2Fixture
	namespace, gateway string
	admin              client.Interface
	connector          agentboot.RuntimeConfig
	session            agentboot.RuntimeSession
	key                ed25519.PublicKey
	// ended counts connector sessions that closed while the test still ran.
	ended atomic.Int32
}

// TestK3sProductRollout deploys twice through the product control-plane
// processes onto the host k3s: a first binding, then a shift between
// revisions that retires the replaced one.
//
// The connector runs in the test process with injected cluster evidence.
// TestK3sConnectorEnrollmentProduct deploys through the released
// codename-agent, which proves that evidence itself.
func TestK3sProductRollout(t *testing.T) {
	namespace := os.Getenv("R3B_NAMESPACE")
	if os.Getenv("CODENAME_TEST_K3S_PRODUCT") != "1" || namespace == "" {
		t.Skip("CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh host")
	}
	f := r2Setup(t, t.Context(), buildR2Binaries(t, "../../../cmd/codename-server"), work.Digest(must(hex.DecodeString(k3sImage))))
	lab := f.seedK3sProduct(namespace, os.Getenv("R3B_GATEWAY_NAMESPACE"))
	first := k3sRelease{plan: "00000000-0000-4000-8000-0000000001e0", operation: "00000000-0000-4000-8000-0000000001e1",
		revision: "00000000-0000-4000-8000-0000000001e2", outbox: "00000000-0000-4000-8000-0000000001e3", generation: 1}
	second := k3sRelease{plan: "00000000-0000-4000-8000-0000000001f0", operation: "00000000-0000-4000-8000-0000000001f1",
		revision: "00000000-0000-4000-8000-0000000001f2", outbox: "00000000-0000-4000-8000-0000000001f3", generation: 2}
	lab.seedRelease(first)
	// The roles carry the edge signer, edge work relay and route completion
	// sockets through which the product issues and finalizes K Gateway routes.
	f.directRoutes, f.routeCompletion = true, true
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	stopConnector := lab.startConnector()
	approver := f.restApprover(3)
	approver.waitClusterVerified(r2ID("00000000-0000-4000-8000-0000000001c0"))

	f.publishOperationStep(first.operation, first.outbox, 0)
	lab.waitSucceeded(first)
	lab.assertK3sReadiness(first.operation, 10)
	lab.assertServing(first.revision)
	lab.waitObserved(first.revision)
	sessions := lab.ended.Load()
	lab.assertSigned(first, []k3sStage{
		{"EnsureRevision", runtime.KubernetesPrepare, first.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, first.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, first.revision, first.revision},
	})
	t.Log("최초 결속: PREPARE -> SHIFT(기대 리비전 없음) -> SHIFT 재검증, 안정 Service가 첫 리비전을 서빙")

	lab.seedRelease(second)
	// The accepted application policy can differ from the retained revision snapshot.
	lab.sql(`UPDATE applications SET (spec,spec_digest)=
    (SELECT spec,sha256(convert_to(spec::text,'UTF8'))
     FROM (SELECT jsonb_set(applications.spec,'{placements,0,rollout}','{"minReadySeconds":12,"drainTimeout":6}') AS spec) AS updated)
WHERE id=$1`, k3sApp)
	// The signer derives the serving revision from node receipts. Rows the worker can write must not move it.
	f.sql(`INSERT INTO release_placement_states (org_id,project_id,environment_id,application_id,placement_id,active_revision_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,id,$2,$2 FROM placements WHERE id=$1
ON CONFLICT (org_id,placement_id) DO UPDATE SET active_revision_id=excluded.active_revision_id, last_healthy_revision_id=excluded.last_healthy_revision_id`,
		k3sPlacement, second.revision)
	f.publishOperationStep(second.operation, second.outbox, 0)
	lab.waitSucceeded(second)
	lab.assertK3sReadiness(second.operation, 12)
	lab.assertServing(second.revision)
	lab.waitObserved(second.revision)
	lab.assertSigned(second, []k3sStage{
		{"EnsureRevision", runtime.KubernetesPrepare, second.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, second.revision, first.revision},
		{"EnsureRevision", runtime.KubernetesShift, second.revision, second.revision},
		{"RetireRevision", 0, first.revision, ""},
	})
	lab.wait("the replaced revision is removed from the cluster", 30*time.Second, func() bool {
		return len(lab.deployments(first.revision)) == 0
	})
	if remaining := lab.deployments(second.revision); len(remaining) != 1 {
		t.Fatalf("serving revision Deployments = %d", len(remaining))
	}
	lab.assertK3sDrain(second.operation)
	var unsettled int
	f.query(`SELECT count(*) FROM signed_envelopes e WHERE e.operation_id = ANY($1::uuid[]) AND NOT EXISTS (
    SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(e.org_id,e.operation_id,e.step_no,e.sequence_no)
      AND r.phase='Completed' AND r.result_code IS NULL)`, &unsettled, []string{first.operation, second.operation})
	if unsettled != 0 {
		t.Fatalf("signed connector works without a completed node receipt: %d", unsettled)
	}
	if ended := lab.ended.Load() - sessions; ended != 0 {
		t.Fatalf("the connector session ended %d times after its first shift", ended)
	}
	t.Log("리비전 전환: signer가 직전 SHIFT 영수증에서 기대 리비전을 정해 서명, 전환 뒤 이전 리비전 회수, 모든 서명 작업에 Completed 영수증")
	t.Log("커넥터 세션: 첫 SHIFT 뒤 끊기지 않음, 서명된 관측이 자원당 한 행으로 기록되고 현재 리비전을 가리킴")
	f.sql("UPDATE environments SET protected=false WHERE id='00000000-0000-4000-8000-0000000000a3'")
	f.kubernetesRoute = f.signerKubernetesRoute()
	api, _, _ := lab.startR4REST(work.Digest(must(hex.DecodeString(k3sImage))))
	lab.assertK3sRestart(api, second)
	lab.assertK3sRollback(api, first, second)
	f.sql("UPDATE environments SET protected=true WHERE id='00000000-0000-4000-8000-0000000000a3'")
	lab.assertApprovedAIRelease(approver, first.revision)
	route := lab.confirmK3sRouteReady(api, first.revision)
	stopConnector()
	lab.deleteRevokedK3sRoute(api, route)
}

func (lab *k3sLab) assertApprovedAIRelease(a *r2RESTApprover, revision string) {
	lab.t.Helper()
	org := "/api/v1/organizations/" + r2Org
	path := r4RESTEnv + "/applications/" + k3sApp
	body := r2Config{"kind": "ai", "scopes": []string{"operations:read", "releases:read", "releases:write"},
		"toolsets": []string{"deploy", "read"}, "risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": 3600}
	var app server.Application
	a.call(a.sessions[0], http.MethodGet, path, nil, http.StatusOK, &app)
	session, proof := a.stepUpAction("createToken", r2Org, "", must(requestproof.Digest(must(json.Marshal(body)))))
	var issued server.TokenIssued
	a.sendAndDecode(session, http.MethodPost, org+"/tokens", body, http.StatusCreated, &issued, map[string]string{"Codename-Step-Up": proof})
	var plan server.ChangePlan
	a.sendAndDecode(issued.Token, http.MethodPost, path+"/releases/plan",
		r2Config{"baseGeneration": app.Metadata.Generation, "revisionRef": revision}, http.StatusCreated, &plan, nil)
	if plan.Status == nil || plan.Status.Phase != "AwaitingApproval" {
		lab.t.Fatal("AI connector release did not require human approval")
	}
	var approvals server.ApprovalPage
	a.call(a.sessions[0], http.MethodGet, org+"/approvals", nil, http.StatusOK, &approvals)
	idx := slices.IndexFunc(approvals.Items, func(item server.Approval) bool { return item.Spec.PlanRef == plan.Metadata.Uid })
	if idx < 0 {
		lab.t.Fatal("missing AI connector release approval")
	}
	approval := approvals.Items[idx].Metadata.Uid.String()
	digest := must(hex.DecodeString(strings.TrimPrefix(plan.Status.Digest, "sha256:")))
	session, proof = a.stepUpScopedAction("approveApproval", r2Org, approval, work.Digest(digest),
		app.Metadata.Project.String(), app.Metadata.Environment.String())
	var approved server.Approval
	headers := map[string]string{"If-Match": strconv.Quote(plan.Status.Digest), "Codename-Step-Up": proof}
	a.sendAndDecode(session, http.MethodPost, org+"/approvals/"+approval+"/approve", r2Config{}, http.StatusOK, &approved, headers)
	var operation server.Operation
	a.sendAndDecode(issued.Token, http.MethodPost, "/api/v1/change-plans/"+plan.Metadata.Uid.String()+"/apply",
		r2Config{"approvalRef": approval}, http.StatusAccepted, &operation, map[string]string{"If-Match": strconv.Quote(plan.Status.Digest)})
	op := operation.Metadata.Uid.String()
	// Simulate natural expiry after acceptance while the connector still has
	// its required readiness window and later stages to sign.
	lab.sql(`UPDATE api_tokens t SET expires_at=t.created_at+interval '1 millisecond'
FROM operations o WHERE (t.org_id,t.id)=(o.org_id,o.actor_id) AND o.id=$1`, op)
	lab.waitSucceeded(k3sRelease{operation: op, revision: revision})
	var signed bool
	lab.query(`SELECT EXISTS (SELECT FROM signed_envelopes e
JOIN step_signing_intents i USING (org_id,operation_id,step_no,sequence_no)
JOIN operations o ON (o.org_id,o.id)=(e.org_id,e.operation_id)
JOIN api_tokens t ON (t.org_id,t.id)=(o.org_id,o.actor_id)
WHERE o.id=$1 AND o.plan_id=$2 AND t.kind='ai' AND i.authorized_action='EnsureRevision' AND e.signed_at > t.expires_at)`,
		&signed, op, plan.Metadata.Uid.String())
	if !signed {
		lab.t.Fatal("the approved AI connector deployment did not receive EnsureRevision after token expiry")
	}
	lab.t.Log("AI 토큰 만료가 수락 이후 Kubernetes EnsureRevision 서명과 배포를 막지 않음")
}

func (a *r2RESTApprover) sendAndDecode(bearer, method, path string, input any, want int, output any, headers map[string]string) {
	a.f.t.Helper()
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Idempotency-Key"] = rand.Text()
	status, payload := a.send(bearer, method, path, input, headers)
	defer clear(payload)
	if status != want {
		a.f.t.Fatalf("%s %s returned HTTP %d, expected %d", method, path, status, want)
	}
	check(a.f.t, json.Unmarshal(payload, output))
}

func (lab *k3sLab) assertK3sReadiness(operation string, seconds int) {
	lab.t.Helper()
	var witnessed bool
	lab.query(`SELECT coalesce(max(e.observed_at)-min(e.observed_at)>=$2::integer * interval '1 second',false)
FROM rollout_workload_evidence e
JOIN step_signing_intents shift USING (org_id,operation_id)
WHERE e.operation_id=$1 AND e.step_no=0 AND shift.step_no=2 AND e.observed_at <= shift.issued_at`, &witnessed, operation, seconds)
	if !witnessed {
		lab.t.Fatal("connector SHIFT did not wait for the default signed readiness window")
	}
}

func (lab *k3sLab) assertK3sDrain(operation string) {
	lab.t.Helper()
	var input []byte
	lab.query("SELECT canonical_input FROM step_signing_intents WHERE operation_id=$1 AND authorized_action='RetireRevision'", &input, operation)
	retirement := must(agentwire.DecodeEnvelopeInput(input)).GetRetireRevision()
	var waited bool
	lab.query(`SELECT i.issued_at >= r.committed_at+interval '6 seconds'
FROM step_signing_intents i JOIN work_receipts r USING (org_id,operation_id)
WHERE i.operation_id=$1 AND i.authorized_action='RetireRevision' AND r.step_no=3 AND r.phase='Completed'`, &waited, operation)
	if retirement.GetDrainTimeoutSeconds() != 6 || !waited {
		lab.t.Fatalf("retirement did not honor the approved drain: seconds=%d waited=%t", retirement.GetDrainTimeoutSeconds(), waited)
	}
}

func (lab *k3sLab) assertK3sRollback(api r4REST, previous, current k3sRelease) {
	lab.t.Helper()
	path := r4RESTEnv + "/applications/" + k3sApp
	var app server.Application
	api.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	rollback := api.apply(api.plan(path+"/releases/rollback/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": k3sPlacement, "revisionRef": previous.revision,
	}))
	release := k3sRelease{operation: work.ID(rollback.Metadata.Uid).String(), revision: previous.revision}
	lab.waitSucceeded(release)
	lab.assertServing(previous.revision)
	lab.assertSigned(release, []k3sStage{
		{"EnsureRevision", runtime.KubernetesPrepare, previous.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, previous.revision, current.revision},
		{"EnsureRevision", runtime.KubernetesShift, previous.revision, previous.revision},
		{"RetireRevision", 0, current.revision, ""},
	})
	lab.assertK3sDrain(release.operation)
}

func (lab *k3sLab) assertK3sRestart(api r4REST, release k3sRelease) {
	lab.t.Helper()
	lab.wait("the signer has a writable connector restart lease", 30*time.Second, func() bool {
		var valid bool
		lab.query(`SELECT coalesce((SELECT restart_capable AND docker_workload_lease_until>statement_timestamp()
FROM agent_progress_checkpoints WHERE agent_id=$1),false)`, &valid, k3sAgent)
		return valid
	})
	path := r4RESTEnv + "/applications/" + k3sApp
	var app server.Application
	api.call(http.MethodGet, path, nil, "", http.StatusOK, &app)
	old := must(lab.admin.AppsV1().Deployments(lab.namespace).Get(lab.ctx, lab.deployments(release.revision)[0], meta.GetOptions{}))
	restart := api.apply(api.plan(path+"/restart/plan", r2Config{
		"baseGeneration": app.Metadata.Generation, "placementRef": k3sPlacement,
	}))
	operation := work.ID(restart.Metadata.Uid).String()
	lab.waitSucceeded(k3sRelease{operation: operation})
	lab.assertSigned(k3sRelease{operation: operation},
		[]k3sStage{{"EnsureRevision", runtime.KubernetesRestart, release.revision, release.revision}})
	var input []byte
	lab.query("SELECT canonical_input FROM step_signing_intents WHERE operation_id=$1", &input, operation)
	intent := must(agentwire.ReadConnectorRevision(input))
	current := must(lab.admin.AppsV1().Deployments(lab.namespace).Get(lab.ctx, old.Name, meta.GetOptions{}))
	pods := must(lab.admin.CoreV1().Pods(lab.namespace).List(lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + release.revision}))
	var applied uint64
	lab.query("SELECT applied_restart_ordinal FROM release_target_states WHERE release_id=$1 AND target_id=$2", &applied, release.operation, k3sTarget)
	const instance = "codename.example/instance"
	if intent.Ordinal != 1 || applied != 1 || current.UID != old.UID || current.Spec.Template.Labels[instance] != "1" ||
		len(pods.Items) != 1 || pods.Items[0].Labels[instance] != "1" {
		lab.t.Fatalf("restart did not replace the running Pod in place: signed=%d applied=%d pods=%d", intent.Ordinal, applied, len(pods.Items))
	}
	lab.assertServing(release.revision)
}

func (f *r2Fixture) seedK3sProduct(namespace, gateway string) *k3sLab {
	f.t.Helper()
	if !strings.HasPrefix(namespace, "cdn-it-") || gateway == "" {
		f.t.Fatal("the product rollout needs the disposable cdn-it- namespaces of the gateway profile")
	}
	adminREST, admin, err := testkit.OpenK3s(os.Getenv("KUBECONFIG"))
	check(f.t, err)
	owned := must(admin.CoreV1().Namespaces().Get(f.ctx, namespace, meta.GetOptions{}))
	if owned.Labels["codename.example/test-run"] != namespace {
		f.t.Fatal("the fixture namespace has no matching ownership label")
	}
	restricted, err := testkit.K3sServiceAccount(f.ctx, admin, adminREST, namespace, os.Getenv("R3B_CONNECTOR"))
	check(f.t, err)
	ca := adminREST.CAData
	if len(ca) == 0 {
		ca = must(os.ReadFile(adminREST.CAFile))
	}
	f.write("cluster-ca.pem", ca, 0o600)
	f.write("cluster-token", []byte(restricted.BearerToken), 0o600)

	public, key, err := ed25519.GenerateKey(rand.Reader)
	check(f.t, err)
	rootPEM, _ := pem.Decode(must(os.ReadFile(filepath.Join(f.root, "ca.pem"))))
	authority := must(pki.New(rootPEM.Bytes, ed25519.NewKeyFromSeed(must(os.ReadFile(filepath.Join(f.root, "private/node-ca.seed"))))))
	now := time.Now().UTC().Truncate(time.Second)
	cert, _, err := authority.Issue(ports.PeerIdentity{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		AgentID: r2ID(k3sAgent), TargetID: r2ID(k3sTarget)}, 2, 1, [32]byte(public), now.Add(-time.Hour), now.Add(11*time.Hour))
	check(f.t, err)
	leaf := must(x509.ParseCertificates(cert.ChainDER))[0]
	f.write("connector.pem", append(r2PEM("CERTIFICATE", leaf.Raw), r2PEM("CERTIFICATE", rootPEM.Bytes)...), 0o600)
	f.write("connector.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key))), 0o600)

	seed := strings.NewReplacer("KEY_HEX", hex.EncodeToString(public), "WORKLOAD_NS", namespace, "GATEWAY_NS", gateway,
		"REPO", k3sRepository, "IMG_HEX", k3sImage).Replace(f.source("k3s_product_seed.sql"))
	f.sql(seed)
	f.sql("INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at,activated_at) VALUES ($1,$2,$3,1,2,$4,$5,$6,$5)",
		r2Org, k3sAgent, leaf.SerialNumber.Bytes(), cert.ChainDER, leaf.NotBefore, leaf.NotAfter)

	fingerprint := sha256.Sum256(public)
	signing := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	return &k3sLab{r2Fixture: f, namespace: namespace, gateway: gateway, admin: admin, key: public,
		connector: agentboot.RuntimeConfig{
			Role: work.RoleClusterConnector, Installation: r2ID(r2Installation), JournalPath: filepath.Join(f.root, "connector-journal.db"),
			Target: work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: r2ID(k3sTarget), AgentID: r2ID(k3sAgent)},
			Kubernetes: &agentboot.KubernetesRuntimeConfig{
				ServiceAccount: kubeexec.ServiceAccount{Server: adminREST.Host,
					CAFile: filepath.Join(f.root, "cluster-ca.pem"), TokenFile: filepath.Join(f.root, "cluster-token")},
				Routing: kubeexec.Config{
					Namespace: namespace, Profile: runtime.ProfileGateway, Class: namespace, Controller: "traefik.io/gateway-controller",
					GatewayName: "r3b-gateway", GatewayNamespace: gateway, GatewayListener: "websecure", Listener: "websecure", TLSSecret: "r3b-tls",
					// The lab has no public DNS for its hosts: the probe sends the
					// approved Host and SNI to the disposable Gateway instead.
					Probe: newK3sGatewayProbe(f.t),
					Evidence: func(context.Context, runtime.TargetRef) kubeexec.Evidence {
						return kubeexec.Evidence{
							ExpiresAt: time.Now().Add(time.Minute), NetworkPolicyEnforced: os.Getenv("R3B_CNI_VERIFIED") == "1",
							SecretsEncrypted: true, RestrictedRBAC: true, CertificateReady: true, IngressControllerReady: true,
						}
					},
				},
			},
		},
		session: agentboot.RuntimeSession{
			Organization: r2ID(r2Org), EnrollmentGeneration: 2, TrustGeneration: 1,
			CertificateFile: filepath.Join(f.root, "connector.pem"), KeyFile: filepath.Join(f.root, "connector.key"),
			RootFile: filepath.Join(f.root, "ca.pem"), RootFingerprint: f.caDigest.String(),
			CPKeyID: "work-test", CPPublicKey: hex.EncodeToString(signing), KeyID: hex.EncodeToString(fingerprint[:]), Version: "0.1.0",
		},
	}
}

func (lab *k3sLab) seedRelease(release k3sRelease) {
	lab.t.Helper()
	lab.sql(strings.NewReplacer("RELEASE_PLAN", release.plan, "RELEASE_OPERATION", release.operation,
		"RELEASE_REVISION", release.revision, "RELEASE_GENERATION", strconv.Itoa(release.generation),
		"IMG_HEX", k3sImage).Replace(lab.source("k3s_product_release.sql")))
}

// startConnector serves the product connector assembly from the test process
// and reopens it whenever its gateway session ends, as its service unit would.
// startConnector serves the in-process connector until the test ends or the
// returned stop is called.
func (lab *k3sLab) startConnector() func() {
	lab.t.Helper()
	ctx, cancel := context.WithCancel(lab.ctx)
	var done sync.WaitGroup
	done.Go(func() {
		for ctx.Err() == nil {
			components, err := agentboot.OpenRuntimeSession(ctx, lab.connector, lab.session)
			if err == nil {
				err = components.Serve(ctx, "https://"+lab.r2Fixture.gateway)
				_ = components.Close()
			}
			if ctx.Err() == nil {
				lab.ended.Add(1)
				lab.t.Logf("connector session ended: %v", err)
				time.Sleep(time.Second)
			}
		}
	})
	stop := sync.OnceFunc(func() {
		cancel()
		done.Wait()
	})
	lab.t.Cleanup(stop)
	return stop
}

func (lab *k3sLab) wait(label string, limit time.Duration, probe func() bool) {
	lab.t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) && lab.ctx.Err() == nil {
		if probe() {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	lab.t.Fatalf("%s: timed out\n%s", label, lab.progress())
}

func (lab *k3sLab) waitSucceeded(release k3sRelease) {
	lab.t.Helper()
	lab.wait("rollout "+release.operation, 3*time.Minute, func() bool {
		var phase, reason string
		lab.query("SELECT phase::text FROM operations WHERE id=$1", &phase, release.operation)
		if phase == "Failed" || phase == "PartiallyApplied" || phase == "Held" || phase == "Cancelled" {
			lab.query("SELECT coalesce(reason::text, '') FROM operations WHERE id=$1", &reason, release.operation)
			lab.t.Fatalf("rollout %s ended %s (%s)\n%s", release.operation, phase, reason, lab.progress())
		}
		return phase == "Succeeded"
	})
}

// waitObserved waits until the recorded observation of the stable Service,
// read back from the bytes the connector signed, names the revision.
func (lab *k3sLab) waitObserved(revision string) {
	lab.t.Helper()
	lab.wait("a signed observation of revision "+revision, 30*time.Second, func() bool {
		rows, err := lab.r2Fixture.admin.Query(lab.ctx, `SELECT report_signing_bytes, report_signature, report_key_id
FROM resource_observations WHERE agent_id=$1 AND observation->>'resource_id'=$2`, k3sAgent, k3sService)
		check(lab.t, err)
		defer rows.Close()
		var seen []string
		for rows.Next() {
			var signing, signature []byte
			var key string
			check(lab.t, rows.Scan(&signing, &signature, &key))
			fingerprint := sha256.Sum256(lab.key)
			if key != hex.EncodeToString(fingerprint[:]) || !ed25519.Verify(lab.key, signing, signature) {
				lab.t.Fatalf("the recorded observation is not signed by the connector key %s", key)
			}
			report := must(agentwire.DecodeCommittedObservation(signing, signature))
			if report.GetReportProof().GetAgentId() != k3sAgent || len(report.GetResources()) != 1 ||
				report.GetResources()[0].GetResourceId() != k3sService {
				lab.t.Fatalf("the recorded observation reports %v", report.GetResources())
			}
			seen = append(seen, report.GetResources()[0].GetRevisionId())
		}
		check(lab.t, rows.Err())
		if len(seen) > 1 {
			lab.t.Fatalf("the Service has %d observation rows", len(seen))
		}
		return len(seen) == 1 && seen[0] == revision
	})
}

// progress describes every connector step for a failure message.
func (lab *k3sLab) progress() string {
	var steps, jobs string
	lab.query(`SELECT coalesce(string_agg(format('%s/%s attempt=%s %s fence=%s signed=%s receipts=[%s]', i.operation_id, i.step_no, i.attempt,
    i.authorized_action, i.resource_fence, e.operation_id IS NOT NULL,
    (SELECT string_agg(r.phase || ':' || coalesce(r.result_code,''), ',' ORDER BY r.report_counter) FROM work_receipts r
     WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(i.org_id,i.operation_id,i.step_no,i.sequence_no))), E'\n'
    ORDER BY i.resource_fence), '')
FROM step_signing_intents i LEFT JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)`, &steps)
	lab.query(`SELECT coalesce(string_agg(format('%s %s %s/%s attempt=%s at=%s finalized=%s %s', kind, state, args->>'operation_id', args->>'step_no',
    attempt, to_char(attempted_at,'HH24:MI:SS.MS'), to_char(finalized_at,'HH24:MI:SS.MS'), errors[array_upper(errors,1)]->>'error'), E'\n' ORDER BY id), '')
FROM codename_queue.river_job WHERE kind='operation.step'`, &jobs)
	var operations string
	lab.query(`SELECT coalesce(string_agg(format('%s %s %s reason=%s finished=%s steps=[%s]', o.id, o.action, o.phase, o.reason,
    to_char(o.finished_at,'HH24:MI:SS.MS'),
    (SELECT string_agg(format('%s lease=%s completed=%s receipts=%s', s.step_no, to_char(s.lease_expires_at,'HH24:MI:SS.MS'),
        to_char(s.completed_at,'HH24:MI:SS.MS'),
        (SELECT string_agg(r.phase || '@' || to_char(r.committed_at,'HH24:MI:SS.MS'), ',' ORDER BY r.report_counter) FROM work_receipts r
         WHERE (r.org_id,r.operation_id,r.step_no)=(s.org_id,s.operation_id,s.step_no))), '; ' ORDER BY s.step_no)
     FROM operation_steps s WHERE (s.org_id,s.operation_id)=(o.org_id,o.id))), E'\n' ORDER BY o.created_at), '')
FROM operations o`, &operations)
	return fmt.Sprintf("steps:\n%s\njobs:\n%s\noperations:\n%s", steps, jobs, operations)
}

func (lab *k3sLab) deployments(revision string) []string {
	lab.t.Helper()
	list := must(lab.admin.AppsV1().Deployments(lab.namespace).List(lab.ctx, meta.ListOptions{LabelSelector: k3sRevision + "=" + revision}))
	names := make([]string, len(list.Items))
	for i, item := range list.Items {
		names[i] = item.Name
	}
	return names
}

// assertServing checks that the stable Service selects the revision and that a
// ready Pod of that revision backs it.
func (lab *k3sLab) assertServing(revision string) {
	lab.t.Helper()
	name := "cn-" + k3sService
	service := must(lab.admin.CoreV1().Services(lab.namespace).Get(lab.ctx, name, meta.GetOptions{}))
	if service.Spec.Selector[k3sRevision] != revision {
		lab.t.Fatalf("stable Service selects %q, want revision %s", service.Spec.Selector[k3sRevision], revision)
	}
	lab.wait("a ready endpoint of revision "+revision, 30*time.Second, func() bool {
		slices := must(lab.admin.DiscoveryV1().EndpointSlices(lab.namespace).List(lab.ctx, meta.ListOptions{
			LabelSelector: "kubernetes.io/service-name=" + name}))
		ready := 0
		for _, slice := range slices.Items {
			for _, endpoint := range slice.Endpoints {
				if endpoint.TargetRef == nil || endpoint.Conditions.Ready == nil || !*endpoint.Conditions.Ready {
					continue
				}
				pod := must(lab.admin.CoreV1().Pods(lab.namespace).Get(lab.ctx, endpoint.TargetRef.Name, meta.GetOptions{}))
				if pod.Labels[k3sRevision] != revision {
					lab.t.Fatalf("the stable Service routes to a Pod of revision %q", pod.Labels[k3sRevision])
				}
				ready++
			}
		}
		return ready == 1
	})
}

// assertSigned compares the works the signer signed for a release, in step order.
func (lab *k3sLab) assertSigned(release k3sRelease, want []k3sStage) {
	lab.t.Helper()
	rows, err := lab.r2Fixture.admin.Query(lab.ctx, `SELECT i.authorized_action, i.canonical_input
FROM step_signing_intents i JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no)
WHERE i.operation_id=$1 AND i.sequence_no=(SELECT max(l.sequence_no) FROM step_signing_intents l
    WHERE (l.org_id,l.operation_id,l.step_no)=(i.org_id,i.operation_id,i.step_no))
ORDER BY i.step_no`, release.operation)
	check(lab.t, err)
	defer rows.Close()
	var got []k3sStage
	for rows.Next() {
		var action string
		var input []byte
		check(lab.t, rows.Scan(&action, &input))
		stage := k3sStage{action: action}
		if action == "RetireRevision" {
			retire := must(agentwire.DecodeEnvelopeInput(input)).GetRetireRevision()
			if retire.GetServiceId() != k3sService || retire.GetNamespace() != lab.namespace {
				lab.t.Fatalf("retirement addresses %s in %s", retire.GetServiceId(), retire.GetNamespace())
			}
			stage.revision = retire.GetRevisionId()
		} else {
			revision := must(agentwire.ReadConnectorRevision(input))
			if revision.Service != r2ID(k3sService) || revision.Namespace != lab.namespace {
				lab.t.Fatalf("revision work addresses %s in %s", revision.Service, revision.Namespace)
			}
			stage.stage, stage.revision = revision.Stage, revision.Revision.String()
			if revision.Expected != (work.ID{}) {
				stage.expected = revision.Expected.String()
			}
		}
		got = append(got, stage)
	}
	check(lab.t, rows.Err())
	if !slices.Equal(got, want) {
		lab.t.Fatalf("signed connector works of %s:\n got %+v\nwant %+v", release.operation, got, want)
	}
}
