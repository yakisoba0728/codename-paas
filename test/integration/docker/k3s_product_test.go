//go:build integration

package docker_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	client "k8s.io/client-go/kubernetes"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/adapters/pki"
	agentboot "github.com/codename-dev/codename/internal/agent/bootstrap"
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
}

// TestK3sProductRollout deploys twice through the product control-plane
// processes onto the host k3s: a first binding, then a shift between
// revisions that retires the replaced one.
//
// The connector's cluster evidence is injected by the test for now. The
// released agent has no verifier that produces it (owner: r3/cluster-evidence);
// once it does, this fixture starts the codename-agent binary instead.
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
	f.startRolesWithWorker(r2Config{"ReleaseRollouts": true}, nil)
	lab.startConnector()

	f.publishOperationStep(first.operation, first.outbox, 0)
	lab.waitSucceeded(first)
	lab.assertServing(first.revision)
	lab.assertSigned(first, []k3sStage{
		{"EnsureRevision", runtime.KubernetesPrepare, first.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, first.revision, ""},
		{"EnsureRevision", runtime.KubernetesShift, first.revision, first.revision},
	})
	t.Log("최초 결속: PREPARE -> SHIFT(기대 리비전 없음) -> SHIFT 재검증, 안정 Service가 첫 리비전을 서빙")

	lab.seedRelease(second)
	// The signer derives the serving revision from node receipts. Rows the worker can write must not move it.
	f.sql(`INSERT INTO release_placement_states (org_id,project_id,environment_id,application_id,placement_id,active_revision_id,last_healthy_revision_id)
SELECT org_id,project_id,environment_id,application_id,id,$2,$2 FROM placements WHERE id=$1
ON CONFLICT (org_id,placement_id) DO UPDATE SET active_revision_id=excluded.active_revision_id, last_healthy_revision_id=excluded.last_healthy_revision_id`,
		k3sPlacement, second.revision)
	f.publishOperationStep(second.operation, second.outbox, 0)
	lab.waitSucceeded(second)
	lab.assertServing(second.revision)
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
	var unsettled int
	f.query(`SELECT count(*) FROM signed_envelopes e WHERE e.operation_id = ANY($1::uuid[]) AND NOT EXISTS (
    SELECT FROM work_receipts r WHERE (r.org_id,r.operation_id,r.step_no,r.sequence_no)=(e.org_id,e.operation_id,e.step_no,e.sequence_no)
      AND r.phase='Completed' AND r.result_code IS NULL)`, &unsettled, []string{first.operation, second.operation})
	if unsettled != 0 {
		t.Fatalf("signed connector works without a completed node receipt: %d", unsettled)
	}
	t.Log("리비전 전환: signer가 직전 SHIFT 영수증에서 기대 리비전을 정해 서명, 전환 뒤 이전 리비전 회수, 모든 서명 작업에 Completed 영수증")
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
	f.sql("INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at) VALUES ($1,$2,$3,1,2,$4,$5,$6)",
		r2Org, k3sAgent, leaf.SerialNumber.Bytes(), cert.ChainDER, leaf.NotBefore, leaf.NotAfter)

	fingerprint := sha256.Sum256(public)
	signing := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	return &k3sLab{r2Fixture: f, namespace: namespace, gateway: gateway, admin: admin,
		connector: agentboot.RuntimeConfig{
			Role: work.RoleClusterConnector, Installation: r2ID(r2Installation), JournalPath: filepath.Join(f.root, "connector-journal.db"),
			Target: work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: r2ID(k3sTarget), AgentID: r2ID(k3sAgent)},
			Kubernetes: &agentboot.KubernetesRuntimeConfig{
				ServiceAccount: kubeexec.ServiceAccount{Server: adminREST.Host,
					CAFile: filepath.Join(f.root, "cluster-ca.pem"), TokenFile: filepath.Join(f.root, "cluster-token")},
				Routing: kubeexec.Config{
					Namespace: namespace, Profile: runtime.ProfileGateway, Class: namespace, Controller: "traefik.io/gateway-controller",
					GatewayName: "r3b-gateway", GatewayNamespace: gateway, GatewayListener: "websecure", Listener: "websecure", TLSSecret: "r3b-tls",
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
	const session = "00000000-0000-4000-8000-0000000000df"
	lab.sql(`INSERT INTO change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,
typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
SELECT p.org_id,$1,p.project_id,p.environment_id,p.actor_id,p.actor_kind,'planAppDeploy',p.subject_kind,$2,
p.input_digest,p.diff_digest,sha256($1::text::bytea),
jsonb_build_object('baseGeneration',1,'placementRefs',jsonb_build_array($3::text),
    'oci',jsonb_build_object('digest','sha256:' || $4::text,'registryRef',$5::text)),
'[]',p.base_generation,p.base_policy_generation,p.trust_generation,'change','rolling',1,'Applied',p.expires_at
FROM change_plans p WHERE p.id='00000000-0000-4000-8000-0000000000a9'`, release.plan, k3sApp, k3sPlacement, k3sImage, k3sRegistry)
	lab.sql("INSERT INTO plan_index VALUES ($1,$2)", release.plan, r2Org)
	lab.sql(`INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,
scope_kind,authority,authority_ref,trust_generation,policy_generation)
SELECT org_id,$1,project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,'environment','managed',$3,1,1
FROM change_plans WHERE id=$2`, release.operation, release.plan, session)
	lab.sql("INSERT INTO operation_index(id,org_id) VALUES ($1,$2)", release.operation, r2Org)
	lab.sql(`INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,authority,
principal_user_id,principal_session_id)
SELECT org_id,id,1,subject_id,actor_id,plan_digest,'managed',actor_id,$2 FROM operations WHERE id=$1`, release.operation, session)
	lab.sql(`INSERT INTO revisions (org_id,project_id,environment_id,application_id,id,spec_digest,immutable_spec,origin_operation_id,origin_plan_id)
SELECT org_id,project_id,environment_id,subject_id,$2,sha256($2::text::bytea),jsonb_build_object('port',80,'repository',$3::text),id,plan_id
FROM operations WHERE id=$1`, release.operation, release.revision, k3sRepository)
	lab.sql(`INSERT INTO revision_artifacts (org_id,project_id,environment_id,application_id,revision_id,artifact_id)
SELECT org_id,project_id,environment_id,application_id,id,$2 FROM revisions WHERE id=$1`, release.revision, k3sArtifact)
	lab.sql(`INSERT INTO releases (org_id,project_id,environment_id,application_id,id,revision_id,generation,phase)
SELECT org_id,project_id,environment_id,application_id,$2,id,$3,'Pending' FROM revisions WHERE id=$1`,
		release.revision, release.operation, release.generation)
	lab.sql(`INSERT INTO release_placements (org_id,project_id,environment_id,application_id,release_id,placement_id)
SELECT org_id,project_id,environment_id,application_id,$1,id FROM placements WHERE id=$2`, release.operation, k3sPlacement)
	lab.sql("UPDATE operations SET release_id=$1 WHERE id=$1", release.operation)
}

// startConnector serves the product connector assembly from the test process
// and reopens it whenever its gateway session ends, as its service unit would.
func (lab *k3sLab) startConnector() {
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
				lab.t.Logf("connector session ended: %v", err)
				time.Sleep(time.Second)
			}
		}
	})
	lab.t.Cleanup(func() {
		cancel()
		done.Wait()
	})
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
		var phase string
		lab.query("SELECT phase::text FROM operations WHERE id=$1", &phase, release.operation)
		if phase == "Failed" || phase == "PartiallyApplied" || phase == "Held" || phase == "Cancelled" {
			lab.t.Fatalf("rollout %s ended %s\n%s", release.operation, phase, lab.progress())
		}
		return phase == "Succeeded"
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
FROM step_signing_intents i LEFT JOIN signed_envelopes e USING (org_id,operation_id,step_no,sequence_no) WHERE i.target_id=$1`, &steps, k3sTarget)
	lab.query(`SELECT coalesce(string_agg(format('%s %s %s', kind, state, errors[array_upper(errors,1)]->>'error'), E'\n' ORDER BY id), '')
FROM codename_queue.river_job WHERE kind='operation.step'`, &jobs)
	return fmt.Sprintf("steps:\n%s\njobs:\n%s", steps, jobs)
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
