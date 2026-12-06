//go:build linux && integration

package e2e

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
	"golang.org/x/crypto/bcrypt"
)

var errDropRegistryDelete = errors.New("fixture registry deletion response dropped")

func (r *r6Lab) startRegistryPullProxy(ctx context.Context, dir string) {
	r.t.Helper()
	backend := r.startContainer(ctx, "registry", r.hostAddress("registry"), &container.Config{
		Image: testkit.AuthenticatedRegistryImage,
		Env: []string{"REGISTRY_HTTP_ADDR=127.0.0.1:5001", "REGISTRY_HTTP_DEBUG_ADDR=127.0.0.1:5002", "REGISTRY_HTTP_RELATIVEURLS=true",
			"REGISTRY_LOG_ACCESSLOG_DISABLED=true", "REGISTRY_STORAGE_DELETE_ENABLED=true"},
	}, &container.HostConfig{})
	name := r.name + "-registry-tls"
	created, err := r.docker.ContainerCreate(ctx, client.ContainerCreateOptions{Name: name,
		Config: &container.Config{Image: testkit.OCIImage, Entrypoint: []string{"/proxy"},
			Cmd: []string{"-test.run=^TestR6RegistryProxy$"}, Env: []string{"CODENAME_E2E_R6_REGISTRY_PROXY=1"},
			Labels: r.labels},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode("container:" + backend),
			Mounts: []mount.Mount{r6Bind(r.peerBinary, "/proxy", true), r6Bind(dir, "/peer", true)}},
	})
	require(r.t, err)
	r.t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		require(r.t, removeStackContainer(cleanup, r.docker, created.ID))
	})
	_, err = r.docker.ContainerStart(ctx, created.ID, client.ContainerStartOptions{})
	require(r.t, err)
}

// TestR6RegistryProxy exposes TLS and requires the fixture's write credential for all registry mutations.
func TestR6RegistryProxy(t *testing.T) {
	if os.Getenv("CODENAME_E2E_R6_REGISTRY_PROXY") != "1" {
		t.Skip("TLS registry peer for the R6 workload pull")
	}
	raw, err := os.ReadFile("/peer/htpasswd")
	require(t, err)
	user, hash, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
	if !ok {
		t.Fatal("registry write credential verifier is missing")
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "127.0.0.1:5001"})
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.StatusCode == http.StatusCreated && response.Request.Method == http.MethodPut &&
			strings.HasPrefix(response.Request.URL.Path, "/v2/"+r6RegistryRepo+"/manifests/") {
			fmt.Println("fixture registry manifest committed")
		}
		if response.StatusCode == http.StatusAccepted && response.Request.Method == http.MethodDelete {
			if target, err := os.ReadFile("/peer/drop-delete"); err == nil && response.Request.URL.Path == "/v2/"+r6RegistryRepo+"/manifests/"+string(target) {
				fmt.Println("fixture registry committed deletion and dropped the response")
				return errDropRegistryDelete
			}
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, request *http.Request, err error) {
		if err == errDropRegistryDelete {
			panic(http.ErrAbortHandler)
		}
		http.Error(w, "fixture registry unavailable", http.StatusBadGateway)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			name, password, present := req.BasicAuth()
			if !present || name != user || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
				w.Header().Set("WWW-Authenticate", `Basic realm="r6"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		req.Header.Del("Authorization")
		proxy.ServeHTTP(w, req)
	})
	peer := &http.Server{Addr: ":" + r6RegistryPort, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	require(t, peer.ListenAndServeTLS("/peer/server.pem", "/peer/server-key.pem"))
}

func (r *r6Installation) connectR6Registry(t *testing.T, daemon testkit.DinDNode) {
	t.Helper()
	_, err := r.engine.NetworkConnect(r.ctx, r.lab.name, client.NetworkConnectOptions{Container: daemon.Name})
	require(t, err)
	ca := strings.ReplaceAll(string(pemBlock("CERTIFICATE", r.lab.ca.Raw)), "\n", "\\n")
	host := r.lab.host("registry") + ":" + r6RegistryPort
	r.docker("exec", daemon.Name, "sh", "-ec", `mkdir -p "/etc/docker/certs.d/$1"; printf '%b' "$2" > "/etc/docker/certs.d/$1/ca.crt"`,
		"install-lab-ca", host, ca)
}

func (r *r6Installation) startEnrolledBuilder(t *testing.T) {
	t.Helper()
	node := r.builder
	artifacts := filepath.Join(r.peers.builderDir, "artifacts")
	checkouts := filepath.Join(r.peers.builderDir, "checkouts")
	require(t, os.Mkdir(artifacts, 0o700))
	require(t, os.Mkdir(checkouts, 0o700))
	cfg, err := json.Marshal(map[string]any{
		"role": "builder", "runtime": "docker", "installationId": r.installation, "targetId": node.target,
		"dockerSocket": r.peers.builderSocket, "enrollmentFile": filepath.Join(node.dir, "session.json"),
		"builder": map[string]any{"dockerPath": "/usr/local/bin/docker", "artifactDir": artifacts, "resourcePrefix": "cn-r6-release-",
			"egress": map[string]any{"dns": "1.1.1.1", "protected": []string{"127.0.0.0/8", r.lab.subnet.String()}}},
	})
	require(t, err)
	dockerCLI := r.stageBuilderCLI(t)
	r.startBuilderGatewayRelay(t)
	const role = "r6-builder-agent"
	r.removeOnCleanup(role)
	opts := []string{"-d", "--name", r.container(role), "--network", "container:" + r.peers.builderContainer,
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "SETPCAP",
		"--security-opt", "no-new-privileges", "--tmpfs", "/var/lib/postgresql",
		"-v", node.dir + ":" + node.dir, "-v", r.peers.builderDir + ":" + r.peers.builderDir,
		"-v", dockerCLI + ":/usr/local/bin/docker:ro",
		// Docker resolves the checkout bind mount from the dedicated daemon, so both processes must see it.
		"-e", "TMPDIR=" + checkouts,
		"-v", r.binary("codename-agent") + ":/codename-agent:ro", "-e", "CODENAME_AGENT_RUNTIME_CONFIG_JSON=" + string(cfg)}
	opts = append(opts, r.lab.trust()...)
	// The shipped unit grants NET_ADMIN to its non-root agent to monitor its own daemon's firewall.
	r.run(append(opts, "--entrypoint", "/usr/bin/setpriv", verifyPeerImage,
		"--reuid", strconv.Itoa(os.Geteuid()), "--regid", strconv.Itoa(os.Getegid()), "--clear-groups",
		"--inh-caps=+net_admin", "--ambient-caps=+net_admin", "--bounding-set=-setuid,-setgid,-setpcap",
		"--no-new-privs", "/codename-agent", "--gateway", "https://"+r.gateway())...)
	r.wait("the enrolled builder's first checkpoint", role, func() bool { return node.checkpoints(t) > 0 })
	r.wait("the enrolled builder's verified isolation", role, func() bool {
		return strings.Contains(string(r.logs(role)), "builder isolation verified")
	})
}

func (r *r6Installation) stageBuilderCLI(t *testing.T) string {
	t.Helper()
	const dockerPath = "/usr/local/bin/docker"
	copy, err := r.engine.CopyFromContainer(r.ctx, r.peers.builderContainer,
		client.CopyFromContainerOptions{SourcePath: dockerPath})
	require(t, err)
	defer func() { require(t, copy.Content.Close()) }()
	archive := tar.NewReader(copy.Content)
	info, err := archive.Next()
	require(t, err)
	if info.Name != "docker" || info.Typeflag != tar.TypeReg || info.Size <= 0 || info.Size > 64<<20 {
		t.Fatal("the pinned DinD image did not return its Docker CLI")
	}
	destination := filepath.Join(r.peers.builderDir, "docker")
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	require(t, err)
	_, copyErr := io.Copy(file, archive)
	closeErr := file.Close()
	require(t, copyErr)
	require(t, closeErr)
	return destination
}

func (r *r6Installation) startBuilderGatewayRelay(t *testing.T) {
	t.Helper()
	const role = "r6-builder-gateway"
	r.removeOnCleanup(role)
	r.run("-d", "--name", r.container(role), "--network", "container:"+r.peers.builderContainer,
		"--user", strconv.Itoa(os.Geteuid())+":"+strconv.Itoa(os.Getegid()), "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "-v", r.peers.peerBinary+":/peer:ro",
		"-v", filepath.Join(r.dir, "run", "net", "gateway.sock")+":/gateway.sock:ro",
		"-v", r.peers.builderDir+":/relay", "-e", "CN_R6_GATEWAY_RELAY="+r.gateway(), "--entrypoint", "/peer",
		testkit.OCIImage, "-test.run=^TestR6BuilderGatewayRelay$")
	r.wait("the builder gateway relay", role, func() bool {
		_, err := os.Stat(filepath.Join(r.peers.builderDir, "gateway-ready"))
		return err == nil
	})
}

func TestR6BuilderGatewayRelay(t *testing.T) {
	address := os.Getenv("CN_R6_GATEWAY_RELAY")
	if address == "" {
		t.Skip("gateway relay in the builder namespace")
	}
	ctx := fixtureContext(t)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", address)
	require(t, err)
	defer listener.Close()
	go relayEntry(ctx, listener, "/gateway.sock")
	require(t, os.WriteFile("/relay/gateway-ready", nil, 0o600))
	<-ctx.Done()
}

func TestBuilderAdvisories(t *testing.T) {
	if os.Getenv("CODENAME_TEST_BUILDKIT") != "1" {
		t.Skip("set CODENAME_TEST_BUILDKIT=1 to run the enrolled builder")
	}
	r, app, operation := deployApprovedGit(t)
	r.checkBuilderAdvisories(t, app, operation)
	r.checkWebhookAdvisories(t, r.localPublicWebhook(t))
	if t.Run("ApprovedAIWork", func(t *testing.T) { r.checkApprovedAIBuild(t, app) }) {
		t.Run("RevokedAIWork", func(t *testing.T) { r.checkRevokedAIBuild(t, app, false) })
		t.Run("DisabledAIIssuer", func(t *testing.T) { r.checkRevokedAIBuild(t, app, true) })
	}
	t.Log("출시 빌더가 RunBuild를 완료했고 출시 워크로드 에이전트의 Git 리비전이 배포됐다")
	builderLog := r.logs("r6-builder-agent")
	leaks := append(r.leakedCanaries(t), r.leaksIn("builder log", builderLog)...)
	for _, log := range [][]byte{builderLog, r.logs("worker"), r.logs("api"), r.logs("gateway"), r.logs("signer")} {
		if githubToken.Match(log) {
			t.Error("a GitHub installation token appears in role logs")
			break
		}
	}
	if len(leaks) != 0 {
		t.Fatalf("credential appears on %v", leaks)
	}
}

// deployApprovedGit runs the observed head through the dedicated builder to the workload node.
func deployApprovedGit(t *testing.T) (*r6Installation, work.ID, work.ID) {
	t.Helper()
	r := startR6Installation(t, true)
	r.registerGit(t)
	r.configureDeployment(t, true)
	r.startEnrolledBuilder(t)
	app := r.declareGitApp(t, "r6-app", "https://github.com/"+r6Repo)
	r.enableGitWorker(t, true)

	// Observing the approved branch creates the release through the worker's GitHub trigger. Observe that operation
	// so a concurrent manual request does not contend with it for the approved builder.
	var operation string
	r.wait("the GitHub-triggered release operation", "worker", func() bool {
		err := r.admin.QueryRow(r.ctx, `
SELECT id::text FROM codename.operations
WHERE org_id=$1 AND subject_id=$2 AND authority='github-trigger' AND action='planAppDeploy'`, r.org, app).Scan(&operation)
		return err == nil
	})
	defer func() {
		if t.Failed() {
			var receipts string
			err := r.admin.QueryRow(r.ctx, `
SELECT coalesce(string_agg(step_no::text || ' ' || phase || ' ' || coalesce(result_code,''), ', ' ORDER BY committed_at), '')
FROM codename.work_receipts WHERE org_id=$1 AND operation_id=$2`, r.org, operation).Scan(&receipts)
			if err != nil {
				t.Logf("read the operation's receipt codes: %s", redacted(err.Error()))
			} else {
				t.Logf("the operation's receipt phases and result codes: %s", redacted(receipts))
			}
		}
	}()
	path := "/api/v1/operations/" + operation
	timer := time.NewTimer(3 * time.Minute)
	defer timer.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	var state server.Operation
	for {
		decode(t, r.api.call(t, http.MethodGet, path, r.owner.session, nil, nil), http.StatusOK, "read Git release operation", &state)
		status := state.Status
		if status != nil {
			if status.Phase == server.OperationPhaseSucceeded {
				break
			}
			switch status.Phase {
			case server.OperationPhaseFailed, server.OperationPhaseHeld, server.OperationPhasePartiallyApplied:
				raw, err := json.Marshal(status)
				require(t, err)
				t.Fatalf("the Git release stopped: %s", redacted(raw))
			}
		}
		select {
		case <-timer.C:
			raw, err := json.Marshal(status)
			require(t, err)
			t.Fatalf("the Git release did not succeed: %s", redacted(raw))
		case <-poll.C:
		}
	}
	return r, app, parseID(t, operation)
}

func (r *r6Installation) planAIBuild(t *testing.T, app work.ID) (apiReply, server.ChangePlan, string) {
	t.Helper()
	s := r.in(t)
	path := r.environment + "/applications/" + app.String()
	var application server.Application
	decode(t, s.api.call(t, http.MethodGet, path, s.owner.session, nil, nil), http.StatusOK, "read builder application", &application)
	project, environment := application.Metadata.Project.String(), application.Metadata.Environment.String()
	token := s.ownerToken(map[string]any{"kind": "ai", "projectRef": project, "scopes": aiScopes, "toolsets": aiToolsets,
		"risk": "change", "ipAllowlist": []string{"127.0.0.0/8"}, "ttlSeconds": tokenTTL})
	reply := s.api.call(t, http.MethodPost, path+"/releases/plan", token, map[string]any{
		"baseGeneration": application.Metadata.Generation, "git": map[string]any{"sourceSha": r6Commit, "buildPoolRef": r.pool},
	}, idempotent())
	var plan server.ChangePlan
	decode(t, reply, http.StatusCreated, "plan Git release as AI", &plan)
	if plan.Status == nil || plan.Status.Phase != "AwaitingApproval" {
		t.Fatal("the AI Git build in a protected environment did not need approval")
	}
	s.approveRuntimeAIPlan(r.orgPath, project, environment, plan, reply.etag)
	return reply, plan, token
}

func (r *r6Installation) checkApprovedAIBuild(t *testing.T, app work.ID) {
	t.Helper()
	s := r.in(t)
	reply, plan, token := r.planAIBuild(t, app)
	op := s.applyRuntimeAIPlan(reply, plan, token)
	s.wait("a RunBuild envelope signed for the approved AI release", "signer", func() bool {
		var signed bool
		var phase, reason string
		require(t, s.admin.QueryRow(s.ctx, `
SELECT o.phase::text,coalesce(o.reason,''),EXISTS (
SELECT FROM codename.signed_envelopes signed
JOIN codename.step_signing_intents intent USING (org_id,operation_id,step_no,sequence_no)
WHERE (signed.org_id,signed.operation_id)=(o.org_id,o.id) AND intent.authorized_action='RunBuild')
FROM codename.operations o JOIN codename.api_tokens token ON (token.org_id,token.id)=(o.org_id,o.actor_id)
WHERE o.org_id=$1 AND o.id=$2 AND o.plan_id=$3 AND token.kind='ai'`,
			s.org, op.Metadata.Uid, plan.Metadata.Uid).Scan(&phase, &reason, &signed))
		if !signed && slices.Contains(finishedPhases, phase) {
			var steps, intents, signatures int
			require(t, s.admin.QueryRow(s.ctx, `
SELECT (SELECT count(*) FROM codename.operation_steps WHERE org_id=$1 AND operation_id=$2),
       (SELECT count(*) FROM codename.step_signing_intents WHERE org_id=$1 AND operation_id=$2),
       (SELECT count(*) FROM codename.signed_envelopes WHERE org_id=$1 AND operation_id=$2)`, s.org, op.Metadata.Uid).Scan(&steps, &intents, &signatures))
			t.Fatalf("the AI release stopped before its RunBuild signature: %s (%s), %d steps, %d signing intents, %d signed envelopes", phase, reason, steps, intents, signatures)
		}
		return signed
	})
	s.succeeded("the approved AI Git release", op.Metadata.Uid.String())
	var verified bool
	require(t, s.admin.QueryRow(s.ctx, `
SELECT EXISTS (
  SELECT FROM codename.verified_builder_evidence
  WHERE org_id=$1 AND operation_id=$2 AND verified_commit=$3
)`, s.org, op.Metadata.Uid, r6Commit).Scan(&verified))
	if !verified {
		t.Fatal("the AI release succeeded without a verified build of the approved commit")
	}
	t.Log("사람이 MFA로 승인한 AI Git 배포의 RunBuild 서명·빌더 영수증·배포 완료를 확인")
}

func (r *r6Installation) checkRevokedAIBuild(t *testing.T, app work.ID, disableIssuer bool) {
	t.Helper()
	s := r.in(t)
	reply, plan, token := r.planAIBuild(t, app)
	resume := s.pauseWorker()
	op := s.applyRuntimeAIPlan(reply, plan, token)
	var tokenID, issuer string
	require(t, s.admin.QueryRow(s.ctx, `
SELECT k.id::text,k.issued_by::text FROM codename.operations o
JOIN codename.api_tokens k ON (k.org_id,k.id)=(o.org_id,o.actor_id) AND k.kind='ai'
WHERE o.org_id=$1 AND o.id=$2`, s.org, op.Metadata.Uid).Scan(&tokenID, &issuer))
	if disableIssuer {
		_, err := s.admin.Exec(s.ctx, "UPDATE codename.users SET disabled_at=clock_timestamp() WHERE id=$1", issuer)
		require(t, err)
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 10*time.Second)
			defer cancel()
			_, err := s.admin.Exec(ctx, "UPDATE codename.users SET disabled_at=NULL WHERE id=$1", issuer)
			require(t, err)
		})
	} else {
		_, err := s.admin.Exec(s.ctx, "UPDATE codename.api_tokens SET revoked_at=clock_timestamp() WHERE org_id=$1 AND id=$2", s.org, tokenID)
		require(t, err)
	}
	resume()
	s.wait("the worker to hold an accepted build after principal revocation", "worker", func() bool {
		var phase, reason string
		var intents int
		require(t, s.admin.QueryRow(s.ctx, `
SELECT o.phase::text,coalesce(o.reason,''),(SELECT count(*) FROM codename.step_signing_intents i
  WHERE (i.org_id,i.operation_id)=(o.org_id,o.id))
FROM codename.operations o WHERE o.org_id=$1 AND o.id=$2`, s.org, op.Metadata.Uid).Scan(&phase, &reason, &intents))
		if intents != 0 || (slices.Contains(finishedPhases, phase) && (phase != "Held" || reason != "principal-revoked")) {
			t.Fatalf("after revocation: %s (%s), signing intents %d", phase, reason, intents)
		}
		return phase == "Held"
	})
	// Release the fixture application for the next revocation case.
	_, err := s.admin.Exec(s.ctx, `UPDATE codename.operations SET phase='Cancelled', reason=NULL, finished_at=clock_timestamp()
WHERE (org_id,id)=($1,$2) AND phase='Held'`, s.org, op.Metadata.Uid)
	require(t, err)
}
