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
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/pki"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/agent/journal"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moby/moby/client"
)

const (
	roleImageRepository = "docker.io/library/busybox"
	roleImageDigest     = "sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	roleImage           = roleImageRepository + ":1.37.0@" + roleImageDigest
)

const (
	r2Installation = "00000000-0000-4000-8000-000000000001"
	r2Org          = "00000000-0000-4000-8000-00000000000a"
	r2Agent        = "00000000-0000-4000-8000-0000000000a6"
	r2Target       = "00000000-0000-4000-8000-0000000000a5"
	r2App          = "00000000-0000-4000-8000-0000000000a8"
	r2Operation    = "00000000-0000-4000-8000-0000000000f1"
	r2Session      = "00000000-0000-4000-8000-0000000000f2"
	r2WorkerUID    = 21001
	r2APIUID       = 21003
)

type r2Config map[string]any

type r2Fixture struct {
	directRoutes               bool
	routeCompletion            bool
	t                          *testing.T
	ctx                        context.Context
	root, prefix, gateway, api string
	enrollment                 string
	dsns                       map[string]string
	admin                      *pgx.Conn
	adminDSN                   string
	database                   *testkit.PostgresFailover
	nodeKey                    ed25519.PrivateKey
	signSeed                   [32]byte
	tokenKey                   [32]byte
	identityKey                [32]byte
	caDigest                   work.Digest
	roles                      map[string]string
	roleListeners              map[string][]net.Listener
	// routeTXT, when set, is the API's route ownership verifier (ReleaseDependencies.RouteTXT); nil keeps the
	// product's public DNS default.
	routeTXT ports.VerifyRouteTXT
	// kubernetesRoute, when set, is the API's K route capability check (ReleaseDependencies.KubernetesRoute), which the
	// product wires to the signer role over IPC.
	kubernetesRoute ports.KubernetesRouteCapabilityChecker
}

func TestR2ProductProcesses(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R2_PRODUCT") != "1" {
		t.Skip("CODENAME_TEST_R2_PRODUCT=1")
	}
	root := buildR2(t)
	ctx, labs := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r2i-", UnixSocket: true})
	var nodes [3]node
	for i, lab := range labs {
		nodes[i] = newNode(t, ctx, lab, byte(i))
	}
	digest := loadFixture(t, ctx, nodes, labs[0].ImageID)
	f := r2Setup(t, ctx, root, digest)
	f.startRoles()
	f.measureRSS()
	socket := strings.TrimPrefix(nodes[0].engine.DaemonHost(), "unix://")
	f.assertCertificateRenewal(socket)
	f.assertSealRotation()
	stale := must(f.database.Standby(f.ctx, "stale", false))
	f.rejectRevokedApprover()
	f.wait("signer signature and worker proposal", func() bool {
		var signed int
		f.query("SELECT count(*) FROM signed_envelopes", &signed)
		return signed == 1
	})
	t.Log("River -> worker lease/fence -> 독립 근거 확인 -> signer 서명 1건")
	f.rejectInvalidReceipts()
	stopAgent := f.startAgent(socket)
	f.wait("mTLS, journal, and worker step advancement", func() bool {
		var completed bool
		f.query("SELECT completed_at IS NOT NULL FROM operation_steps", &completed)
		return completed
	})
	f.wait("signer ACK for completed receipt", func() bool {
		var counter int
		f.query("SELECT coalesce(max(counter),-1) FROM agent_progress_checkpoints WHERE agent_id='"+r2Agent+"'", &counter)
		return counter == 2
	})
	var receipts, inbox int
	f.query("SELECT count(*) FROM work_receipts", &receipts)
	f.query("SELECT count(*) FROM receipt_inbox WHERE processed_at IS NOT NULL AND get_byte(frame,0) <> 0", &inbox)
	if receipts != 2 || inbox != 6 {
		t.Fatalf("receipts=%d inbox=%d", receipts, inbox)
	}
	effects := must(nodes[0].engine.ContainerList(ctx, client.ContainerListOptions{}))
	if len(effects.Items) != 1 || !strings.Contains(effects.Items[0].Image, digest.String()) {
		t.Fatalf("unexpected DinD workload count %d", len(effects.Items))
	}
	t.Log("실제 codename-agent mTLS -> DinD 실행 -> SQLite Accepted/Completed -> gateway 수신함 -> worker 완료 -> signer ACK 2건")
	f.checkDatabaseGrants()
	f.assertHistoryFailover(socket, stopAgent, stale)

}

func buildR2(t *testing.T) string {
	t.Helper()
	root := buildR2Binaries(t, "../../../cmd/codename-server", "../../../cmd/codename-agent")
	if probe := os.Getenv("CN_TEST_VM_SIGNER_PROBE"); probe != "" {
		target := filepath.Join(root, "signer-probe.test")
		check(t, os.WriteFile(target, must(os.ReadFile(probe)), 0o755))
		check(t, os.Chmod(target, 0o755))
	} else {
		runR2Build(t, "test", "-c", "-o", filepath.Join(root, "signer-probe.test"), "../../../internal/transport/cpipc")
	}
	return root
}

func buildR2Binaries(t *testing.T, packages ...string) string {
	t.Helper()
	root := must(os.MkdirTemp("", "cn-r2i-product-"))
	t.Cleanup(func() { check(t, os.RemoveAll(root)) })
	check(t, os.Chmod(root, 0o755))
	if directory := os.Getenv("CN_TEST_VM_BINARY_DIR"); directory != "" {
		for _, pkg := range packages {
			binary := filepath.Base(pkg)
			target := filepath.Join(root, binary)
			check(t, os.WriteFile(target, must(os.ReadFile(filepath.Join(directory, binary))), 0o755))
			check(t, os.Chmod(target, 0o755))
		}
		return root
	}
	buildArgs := []string{"build", "-o", root}
	if os.Getenv("CN_TEST_R2_COVERAGE_DIR") != "" {
		const module = "github.com/codename-dev/codename/"
		covered := []string{module + "cmd/codename-server", module + "internal/adapters/postgres",
			module + "internal/cp/gateway", module + "internal/cp/signer", module + "internal/cp/worker", module + "internal/transport/cpipc"}
		if agentPackages := os.Getenv("CN_TEST_R2_AGENT_COVERPKG"); agentPackages != "" {
			covered = append(covered, strings.Split(agentPackages, ",")...)
		}
		buildArgs = append(buildArgs, "-cover", "-covermode=atomic", "-coverpkg="+strings.Join(covered, ","))
	}
	runR2Build(t, append(buildArgs, packages...)...)
	// The role containers run as other users, so the binaries must not depend on the caller's umask.
	for _, entry := range must(os.ReadDir(root)) {
		check(t, os.Chmod(filepath.Join(root, entry.Name()), 0o755))
	}
	return root
}

func runR2Build(t *testing.T, args ...string) {
	t.Helper()
	out, err := execargv.RunProductFixtureGo(t.Context(), args...)
	if err != nil {
		t.Fatalf("fixture build: %v: %s", err, out)
	}
}

func r2Setup(t *testing.T, ctx context.Context, root string, image work.Digest) *r2Fixture {
	t.Helper()
	database, dsn := testkit.NewPostgresFailover(t)
	f := r2SetupDatabase(t, ctx, root, image, dsn, 13*time.Hour)
	f.database = database
	return f
}

func r2SetupDatabase(t *testing.T, ctx context.Context, root string, image work.Digest, dsn string, certificateAge time.Duration) *r2Fixture {
	t.Helper()
	admin := must(pgx.Connect(ctx, dsn))
	f := &r2Fixture{t: t, ctx: ctx, admin: admin, adminDSN: dsn, root: root, prefix: "cn-r2i-" + strings.ToLower(rand.Text()), dsns: make(map[string]string),
		roles: make(map[string]string), roleListeners: make(map[string][]net.Listener)}
	f.gateway = f.reserveRoleAddress("gateway")
	f.enrollment = f.reserveRoleAddress("gateway")
	f.api = f.reserveRoleAddress("api")
	t.Cleanup(func() { check(t, f.admin.Close(context.WithoutCancel(ctx))) })
	f.sql(testkit.PostgresInstallSQL(t, "../../../db", "codename_test"))
	f.sql("REVOKE CONNECT,TEMP ON DATABASE codename_test FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC")
	for _, role := range []string{"migrator", "api", "gateway", "worker", "signer"} {
		f.roleLogin(role)
	}
	cfg := must(pgxpool.ParseConfig(f.dsns["migrator"]))
	cfg.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	pool := must(pgxpool.NewWithConfig(ctx, cfg))
	defer pool.Close()
	for _, path := range must(filepath.Glob("../../../db/migrations/*.sql")) {
		up, _, ok := strings.Cut(f.source(path), "-- +goose Down")
		if !ok {
			t.Fatalf("migration has no Down boundary: %s", path)
		}
		for _, batch := range testkit.PostgresMigrationStatements(up) {
			if _, err := pool.Exec(ctx, batch); err != nil {
				t.Fatalf("%s: %v", filepath.Base(path), err)
			}
		}
	}
	check(t, queue.Migrate(ctx, pool))
	acl := strings.ReplaceAll(f.source("../../../db/river-access.sql"), `:'INSTALLATION_ID'`, "'"+r2Installation+"'")
	_, err := pool.Exec(ctx, acl)
	check(t, err)
	seed := f.source("../postgres/testdata/seed.sql")
	after := strings.SplitN(strings.SplitN(seed, "\n\\set d32 ", 2)[1], "\n", 2)[1]
	f.sql("SET search_path=codename,pg_catalog;\n" + strings.ReplaceAll(after, ":d32", "decode(repeat('ab',32),'hex')"))
	f.seedCertificates(certificateAge)
	f.seedWork(image)
	return f
}

// roleLogin creates a login that may only assume the product role, the way an installation provisions its roles.
func (f *r2Fixture) roleLogin(role string) {
	f.t.Helper()
	password := rand.Text()
	login := pgx.Identifier{"cn_r2i_" + role}.Sanitize()
	base := pgx.Identifier{"codename_" + role}.Sanitize()
	f.sql("CREATE ROLE " + login + " LOGIN NOINHERIT PASSWORD '" + password + "'; GRANT " + base + " TO " + login +
		" WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE codename_test TO " + login)
	u := must(url.Parse(f.adminDSN))
	u.User = url.UserPassword("cn_r2i_"+role, password)
	f.dsns[role] = u.String()
}

func r2Address(t *testing.T) string {
	t.Helper()
	listener := must((&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0"))
	defer func() { check(t, listener.Close()) }()
	return listener.Addr().String()
}

func (f *r2Fixture) reserveRoleAddress(role string) string {
	listener := must((&net.ListenConfig{}).Listen(f.t.Context(), "tcp", "127.0.0.1:0"))
	f.roleListeners[role] = append(f.roleListeners[role], listener)
	f.t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

func (f *r2Fixture) seedCertificates(age time.Duration) {
	f.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, rootKey, err := pki.CreateRoot(now.Add(-24*time.Hour), 72*time.Hour)
	check(f.t, err)
	root := must(x509.ParseCertificate(rootDER))
	f.caDigest = sha256.Sum256(rootDER)
	f.write("ca.pem", r2PEM("CERTIFICATE", rootDER), 0o644)
	agentPublic, key, err := ed25519.GenerateKey(rand.Reader)
	check(f.t, err)
	f.nodeKey = key
	ca := must(pki.New(rootDER, rootKey))
	issued := now.Add(-age)
	cert, _, err := ca.Issue(ports.PeerIdentity{InstallationID: r2ID(r2Installation), OrganizationID: r2ID(r2Org),
		AgentID: r2ID(r2Agent), TargetID: r2ID(r2Target)}, 2, 1, [32]byte(agentPublic), issued, issued.Add(24*time.Hour))
	check(f.t, err)
	leaf := must(x509.ParseCertificates(cert.ChainDER))[0]
	f.write("node.pem", append(r2PEM("CERTIFICATE", leaf.Raw), r2PEM("CERTIFICATE", rootDER)...), 0o600)
	f.write("node.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key))), 0o600)
	serverPublic, serverKey, err := ed25519.GenerateKey(rand.Reader)
	check(f.t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	f.write("gateway.pem", r2PEM("CERTIFICATE", must(x509.CreateCertificate(rand.Reader, template, root, serverPublic, rootKey))), 0o644)
	f.write("gateway.key", r2PEM("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(serverKey))), 0o400)
	rand.Read(f.signSeed[:])
	f.mkdir("private", 0o700)
	f.write("private/work.seed", f.signSeed[:], 0o400)
	f.write("private/node-ca.seed", rootKey.Seed(), 0o400)
	rand.Read(f.tokenKey[:])
	f.write("private/enrollment-token.key", f.tokenKey[:], 0o400)
	fingerprint := sha256.Sum256(agentPublic)
	f.sql("UPDATE agents SET public_key_fingerprint=$1,enrollment_generation=2 WHERE id=$2", fingerprint[:], r2Agent)
	f.sql("INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,certificate_chain_der,issued_at,expires_at) VALUES ($1,$2,$3,1,2,$4,$5,$6)",
		r2Org, r2Agent, leaf.SerialNumber.Bytes(), cert.ChainDER, leaf.NotBefore, leaf.NotAfter)
	f.sql("INSERT INTO agent_sealing_keys (org_id,agent_id,enrollment_generation,key_id,public_key) VALUES ($1,$2,2,sha256($3),$3)",
		r2Org, r2Agent, agentPublic)
	public := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	f.sql("INSERT INTO trust_keys VALUES ($1,'work-test','work-signing',1,$2,now()-interval '1 minute',now()+interval '24 hours',NULL)", r2Installation, []byte(public))
	f.sql("DELETE FROM agent_progress_checkpoints; UPDATE installations SET issuance_locked=false,bootstrapped_at=now()")
}

func (f *r2Fixture) seedWork(image work.Digest) {
	f.t.Helper()
	sql := f.source("r2_product_seed.sql")
	sql = strings.NewReplacer("IMG_HEX", image.String(), "REPO", fixtureRepo).Replace(sql)
	f.sql(sql)
}

func (f *r2Fixture) startRoles() {
	f.t.Helper()
	f.startRolesWithWorker(nil, nil)
}

func (f *r2Fixture) startRolesWithWorker(extra r2Config, mounts []string, apiOptions ...string) {
	f.t.Helper()
	signerUID, group := os.Geteuid(), os.Getegid()
	if signerUID == 0 {
		f.t.Fatal("non-root host UID required")
	}
	workerUID, gatewayUID, apiUID := r2WorkerUID, 21002, r2APIUID
	f.mkdir("ipc", os.ModeSetgid|0o750)
	f.mkdir("backup-probe", os.ModeSetgid|0o750)
	f.mkdir("enrollment-lookup", os.ModeSetgid|0o750)
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		strconv.Itoa(apiUID), "/lab/enrollment-lookup")
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		strconv.Itoa(workerUID), "/lab/backup-probe")
	var signerEdge, workerEdge, gatewayEdge []string
	if f.directRoutes {
		f.mkdir("edge-ipc", os.ModeSetgid|0o750)
		f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
			strconv.Itoa(gatewayUID), "/lab/edge-ipc")
		signerEdge = []string{"-e", "CODENAME_EDGE_SIGNER_SOCKET=/sockets/edge-sign.sock", "-e", "CODENAME_EDGE_SIGNER_WORKER_UID=" + strconv.Itoa(workerUID)}
		workerEdge = []string{"-v", f.root + "/edge-ipc:/edge-ipc:ro", "-e", "CODENAME_EDGE_WORK_SOCKET=/edge-ipc/work.sock",
			"-e", "CODENAME_EDGE_WORK_GATEWAY_UID=" + strconv.Itoa(gatewayUID), "-e", "CODENAME_EDGE_SIGNER_SOCKET=/sockets/edge-sign.sock",
			"-e", "CODENAME_EDGE_SIGNER_UID=" + strconv.Itoa(signerUID)}
		gatewayEdge = []string{"-v", f.root + "/edge-ipc:/edge-ipc"}
	}
	var workerRoute, apiRoute []string
	if f.directRoutes && f.routeCompletion {
		// The API serves route completion; the worker finalizes signed route removals through it.
		f.mkdir("route-completion", os.ModeSetgid|0o750)
		f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
			strconv.Itoa(apiUID), "/lab/route-completion")
		workerRoute = []string{"-v", f.root + "/route-completion:/route:ro", "-e", "CODENAME_ROUTE_COMPLETION_SOCKET=/route/completion.sock",
			"-e", "CODENAME_ROUTE_COMPLETION_API_UID=" + strconv.Itoa(apiUID)}
		apiRoute = []string{"-v", f.root + "/route-completion:/route", "-e", "CODENAME_ROUTE_COMPLETION_SOCKET=/route/completion.sock",
			"-e", "CODENAME_ROUTE_COMPLETION_WORKER_UID=" + strconv.Itoa(workerUID)}
	}
	f.startRole("signer", signerUID, group, r2Config{
		"SigningSeed": "/private/work.seed", "NodeCAKey": "/private/node-ca.seed", "SigningKeyID": "work-test", "NodeCA": "/ca.pem",
		"EnrollmentTokenKey":     "/private/enrollment-token.key",
		"EnrollmentLookupSocket": r2Endpoint("/lookup/enrollment.sock", apiUID),
		"WorkerSocket":           r2Endpoint("/sockets/work.sock", workerUID), "GatewaySocket": r2Endpoint("/sockets/agent.sock", gatewayUID),
	}, append([]string{"-v", f.root + "/private:/private:ro", "-v", f.root + "/ca.pem:/ca.pem:ro", "-v", f.root + "/ipc:/sockets", "-v", f.root + "/enrollment-lookup:/lookup:ro",
		"-e", "CODENAME_TRANSITION_SIGNER_SOCKET=/sockets/transition.sock", "-e", "CODENAME_TRANSITION_SIGNER_API_UID=" + strconv.Itoa(apiUID)}, signerEdge...)...)
	f.wait("role socket availability", func() bool {
		_, err := os.Stat(filepath.Join(f.root, "ipc/agent.sock"))
		return err == nil
	})
	worker := r2Config{
		"WorkerPrincipal": "00000000-0000-4000-8000-000000000031", "WorkerSocket": r2Endpoint("/sockets/work.sock", signerUID),
	}
	for key, value := range extra {
		worker[key] = value
	}
	f.startRole("worker", workerUID, group, worker, append([]string{"-v", f.root + "/ipc:/sockets:ro",
		"-v", f.root + "/backup-probe:/probe", "-e", "CODENAME_BACKUP_PROBE_SOCKET=/probe/backup.sock",
		"-e", "CODENAME_BACKUP_API_UID=" + strconv.Itoa(apiUID)}, append(append(mounts, workerEdge...), workerRoute...)...)...)
	f.wait("backup probe on the deployment worker", func() bool {
		info, err := os.Stat(filepath.Join(f.root, "backup-probe/backup.sock"))
		return err == nil && info.Mode()&os.ModeSocket != 0
	})
	// The fixture bind mount exposes the TLS key only to the gateway process.
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		strconv.Itoa(gatewayUID), "/lab/gateway.key")
	gateway := r2Config{
		"Listen": f.gateway, "EnrollmentListen": f.enrollment, "NodeCA": "/ca.pem", "TLSKey": "/gateway.key", "TLSCertificate": "/gateway.pem",
		"GatewaySocket": r2Endpoint("/sockets/agent.sock", signerUID),
	}
	if f.directRoutes {
		gateway["EdgeRelay"] = r2Endpoint("/edge-ipc/work.sock", workerUID)
	}
	f.startRole("gateway", gatewayUID, group, gateway, append([]string{"-v", f.root + "/ipc:/sockets:ro", "-v", f.root + "/ca.pem:/ca.pem:ro",
		"-v", f.root + "/gateway.key:/gateway.key:ro", "-v", f.root + "/gateway.pem:/gateway.pem:ro"}, gatewayEdge...)...)
	// The fixture keeps the API identity key so a test can bootstrap a human through the identity service.
	rand.Read(f.identityKey[:])
	f.write("identity.key", f.identityKey[:], 0o400)
	f.docker("run", "--rm", "--network", "none", "-v", f.root+":/lab", "--entrypoint", "/bin/chown", roleImage,
		strconv.Itoa(apiUID), "/lab/identity.key")
	f.sql("UPDATE installations SET management_origin=$1 WHERE id=$2", "http://"+f.api, r2Installation)
	f.startRole("api", apiUID, group, nil, append([]string{
		"--tmpfs", fmt.Sprintf("/bootstrap:mode=0700,uid=%d,gid=%d", apiUID, apiUID),
		"-v", f.root + "/identity.key:/identity.key:ro", "-v", f.root + "/enrollment-lookup:/lookup",
		"-v", f.root + "/ipc:/sockets:ro",
		"-e", "CODENAME_TRANSITION_SIGNER_SOCKET=/sockets/transition.sock", "-e", "CODENAME_TRANSITION_SIGNER_UID=" + strconv.Itoa(signerUID),
		"-e", "CODENAME_ENROLLMENT_LOOKUP_SOCKET=/lookup/enrollment.sock", "-e", "CODENAME_ENROLLMENT_LOOKUP_SIGNER_UID=" + strconv.Itoa(signerUID),
		"-e", "CODENAME_INSTALLATION_ID=" + r2Installation, "-e", "CODENAME_DATABASE_DSN_FILE=/database",
		"-e", "CODENAME_IDENTITY_KEY_FILE=/identity.key", "-e", "CODENAME_BOOTSTRAP_SOCKET=/bootstrap/local.sock",
		"-e", "CODENAME_MANAGEMENT_ADDRESS=" + f.api}, append(apiRoute, apiOptions...)...)...)
	f.wait("management API", func() bool {
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		req := must(http.NewRequestWithContext(ctx, http.MethodGet, "http://"+f.api+"/api/v1/access", nil))
		res, err := (&http.Client{Timeout: time.Second}).Do(req)
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusUnauthorized
	})
	f.t.Logf("제품 CP 역할 시작 api=%d worker=%d gateway=%d signer=%d", apiUID, workerUID, gatewayUID, signerUID)
}

func r2Endpoint(path string, peer int) r2Config { return r2Config{"Path": path, "PeerUID": peer} }

func (f *r2Fixture) startRole(role string, uid, group int, cfg r2Config, options ...string) {
	f.t.Helper()
	f.startRoleInstance(role, role, uid, group, cfg, options...)
}

func (f *r2Fixture) startRoleInstance(role, instance string, uid, group int, cfg r2Config, options ...string) {
	f.t.Helper()
	f.write(instance+".dsn", []byte(f.dsns[role]), 0o400)
	files := []string{"/lab/" + instance + ".dsn"}
	name := f.prefix + "-" + instance
	args := []string{"run", "-d", "--name", name, "--network", "host", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", fmt.Sprintf("%d:%d", uid, uid), "--group-add", strconv.Itoa(group),
		"-v", f.root + "/codename-server:/codename-server:ro", "-v", f.root + "/" + instance + ".dsn:/database:ro"}
	if cfg != nil {
		cfg["Installation"], cfg["DatabaseDSNFile"] = r2Installation, "/database"
		f.write(instance+".config", must(json.Marshal(cfg)), 0o400)
		files = append(files, "/lab/"+instance+".config")
		args = append(args, "-e", "CODENAME_ROLE_CONFIG=/config", "-v", f.root+"/"+instance+".config:/config:ro")
	}
	if uid != os.Getuid() {
		chown := []string{"run", "--rm", "--network", "none", "-v", f.root + ":/lab", "--entrypoint", "/bin/chown", roleImage, strconv.Itoa(uid)}
		f.docker(append(chown, files...)...)
	}
	var coverageDir string
	var coverageEngine *client.Client
	if directory := os.Getenv("CN_TEST_R2_COVERAGE_DIR"); directory != "" {
		coverageDir = must(os.MkdirTemp(directory, "role-"))
		check(f.t, os.Chmod(coverageDir, 0o770))
		args = append(args, "-v", coverageDir+":/coverage", "-e", "GOCOVERDIR=/coverage")
		coverageEngine = f.roleEngine()
	}
	args = append(args, options...)
	args = append(args, "--entrypoint", "/codename-server", roleImage, "--role", role)
	f.t.Cleanup(func() {
		stopTimeout, cleanupTimeout := "4", 10*time.Second
		if coverageDir != "" {
			// A worker can use River's full five-second drain after a database failover.
			stopTimeout, cleanupTimeout = "15", 20*time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		defer cancel()
		output, err := execargv.RunProductFixtureDocker(ctx, "stop", "--timeout", stopTimeout, name)
		if coverageEngine != nil {
			if err != nil {
				f.t.Errorf("stop instrumented role %s: %v: %s", instance, err, output)
			}
			f.requireRoleCoverage(ctx, coverageEngine, name, coverageDir)
		}
		if f.t.Failed() {
			// An empty log means the role wrote nothing (the gateway logs only
			// warnings such as a slow or missing receipt ack); a failed
			// collection says so instead of looking like an empty log.
			output, err := execargv.RunProductFixtureDocker(ctx, "logs", name)
			switch {
			case err != nil:
				f.t.Logf("%s: logs not collected: %v: %s", role, err, output)
			case len(output) == 0:
				f.t.Logf("%s: (no output)", role)
			default:
				f.t.Logf("%s: %s", role, output)
			}
		}
		_, _ = execargv.RunProductFixtureDocker(ctx, "rm", "-f", name)
	})
	for _, listener := range f.roleListeners[instance] {
		check(f.t, listener.Close())
	}
	delete(f.roleListeners, instance)
	f.docker(args...)
	f.roles[instance] = name
}

func (f *r2Fixture) requireRoleCoverage(ctx context.Context, engine *client.Client, name, directory string) {
	f.t.Helper()
	container, err := engine.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil || container.Container.State == nil {
		f.t.Errorf("inspect instrumented role %s: state unavailable (%v)", name, err)
		return
	}
	started, err := time.Parse(time.RFC3339Nano, container.Container.State.StartedAt)
	if err != nil {
		f.t.Errorf("read start time of instrumented role %s: %v", name, err)
		return
	}
	// A role can exit during database failover, or restart with the same container and coverage directory.
	for _, counter := range r2CoverageCounters(f.t, directory, "covcounters.*") {
		info, err := os.Stat(counter)
		if err == nil && info.Size() > 0 && !info.ModTime().Before(started) {
			return
		}
	}
	f.t.Errorf("role %s did not write a coverage counter for its latest start", name)
}

func (f *r2Fixture) rejectRevokedApprover() {
	f.t.Helper()
	const membership = " WHERE org_id='" + r2Org + "' AND user_id='00000000-0000-4000-8000-0000000000a1'"
	f.sql("UPDATE memberships SET revoked_at=now()" + membership)
	f.publish()
	f.wait("worker prepares the unsigned proposal", func() bool {
		var prepared bool
		f.query("SELECT EXISTS (SELECT FROM step_signing_intents)", &prepared)
		return prepared
	})
	f.writeProductSignerReference()
	f.probeProductSigner("deny")
	var signatures int
	f.query("SELECT count(*) FROM signed_envelopes", &signatures)
	if signatures != 0 {
		f.t.Fatal("revoked approver produced a signed envelope")
	}
	f.sql("UPDATE memberships SET revoked_at=NULL" + membership)
	f.checkProductSignerHolds()
	f.t.Log("폐기된 승인 주체의 signer 서명 0건, 같은 리스의 정상 대조군을 이어서 검증")
}

func (f *r2Fixture) publish() { f.publishStep(0) }

func (f *r2Fixture) publishStep(step work.StepNumber) {
	f.t.Helper()
	f.publishOperationStep(r2Operation, "00000000-0000-4000-8000-0000000000f3", step)
}

func (f *r2Fixture) publishOperationStep(operation, outbox string, step work.StepNumber) {
	f.t.Helper()
	store := must(postgres.Open(f.ctx, f.dsns["api"], postgres.API, 1))
	defer store.Close()
	org := r2ID(r2Org)
	principal := must(model.NewSubject(model.SubjectID(r2ID("00000000-0000-4000-8000-0000000000a1")), model.SubjectHuman))
	scope := must(model.NewTenantScope(principal, work.ScopeOrganization, model.ScopeRef{InstallationID: r2ID(r2Installation), OrganizationID: org}))
	check(f.t, store.InTenantTx(f.ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return tx.Outbox().InsertNotice(ctx, ports.DispatchNotice{
			DispatchRef: ports.DispatchRef{OrganizationID: org, OutboxID: r2ID(outbox)},
			OperationID: ports.OperationID(r2ID(operation)), TrustGeneration: 1, Step: step,
		})
	}))
	f.t.Log("실제 API DB 로그인으로 outbox 발행 1건 (승인 및 관리 API 픽스처)")
}

func (f *r2Fixture) startAgent(socket string) func() {
	f.t.Helper()
	return f.startAgentWithReturn(socket, false)
}

func (f *r2Fixture) startAgentWithReturn(socket string, expiredReturn bool) func() {
	rt := r2Config{"role": "workload", "runtime": "docker", "installationId": r2Installation,
		"targetId": r2Target, "agentId": r2Agent, "dockerSocket": socket}
	return f.startR2Agent(rt, expiredReturn)
}

func (f *r2Fixture) startR2Agent(rt r2Config, expiredReturn bool) func() {
	f.t.Helper()
	public := ed25519.NewKeyFromSeed(f.signSeed[:]).Public().(ed25519.PublicKey)
	session := r2Config{"InstallationID": r2Installation, "OrganizationID": r2Org, "AgentID": r2Agent, "TargetID": r2Target,
		"Certificate": filepath.Join(f.root, "node.pem"), "Identity": filepath.Join(f.root, "node.key"), "CA": filepath.Join(f.root, "ca.pem"),
		"CAFingerprint": f.caDigest.String(), "Journal": filepath.Join(f.root, "journal.db"), "EnrollmentGeneration": 2,
		"TrustGeneration": 1, "SigningKeyID": "work-test", "SigningPublicKey": hex.EncodeToString(public)}
	if expiredReturn {
		session["EnrollmentAddress"] = "https://" + f.enrollment
		session["ReturnDirectory"] = filepath.Join(f.root, "return")
	}
	f.write("session.json", must(json.Marshal(session)), 0o600)
	return f.runAgent(filepath.Join(f.root, "session.json"), rt, filepath.Join(f.root, "agent.log"))
}

// runAgent starts the shipped agent with the supplied runtime and session configurations.
func (f *r2Fixture) runAgent(session string, runtime r2Config, log string, extraEnv ...string) func() {
	f.t.Helper()
	logFile := must(os.OpenFile(log, os.O_CREATE|os.O_RDWR, 0o600))
	env := []string{"CODENAME_AGENT_SESSION_CONFIG=" + session,
		"CODENAME_AGENT_RUNTIME_CONFIG_JSON=" + string(must(json.Marshal(runtime)))}

	return f.startAgentProcess(logFile, append(env, extraEnv...))
}

func (f *r2Fixture) startAgentProcess(logFile *os.File, env []string) func() {
	f.t.Helper()
	ctx := f.ctx
	if os.Getenv("CN_TEST_R2_AGENT_COVERPKG") != "" {
		// The test context is canceled before cleanup. Let the agent flush coverage on interrupt.
		ctx = context.WithoutCancel(ctx)
	}
	process, wait, err := execargv.StartProductFixtureAgent(ctx, filepath.Join(f.root, "codename-agent"), "https://"+f.gateway, env, logFile)
	check(f.t, err)
	stop := sync.OnceFunc(func() {
		timer := time.AfterFunc(5*time.Second, func() { _ = process.Kill() })
		defer timer.Stop()
		_ = process.Signal(os.Interrupt)
		_ = wait()
		requireR2AgentCoverage(f.t, process)
		check(f.t, logFile.Close())
		if f.t.Failed() {
			f.t.Logf("codename-agent: %s", f.source(logFile.Name()))
		}
	})
	f.t.Cleanup(stop)
	return stop
}

func r2CoverageCounters(t *testing.T, directory, pattern string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(directory, pattern))
	check(t, err)
	return files
}

func requireR2AgentCoverage(t *testing.T, process *os.Process) {
	t.Helper()
	if os.Getenv("CN_TEST_R2_AGENT_COVERPKG") == "" {
		return
	}
	pattern := "covcounters.*." + strconv.Itoa(process.Pid) + ".*"
	if len(r2CoverageCounters(t, os.Getenv("GOCOVERDIR"), pattern)) == 0 {
		t.Errorf("codename-agent PID %d did not write a coverage counter", process.Pid)
	}
}

func (f *r2Fixture) assertCertificateRenewal(socket string) {
	f.t.Helper()
	issued := f.leavePendingRenewal()
	stop := f.startAgent(socket)
	defer stop()
	f.wait("certificate renewal reclaimed and first hello", func() bool {
		var activated bool
		f.query(`SELECT count(*) FILTER (WHERE safe_fields->>'event'='issued')=1
          AND count(*) FILTER (WHERE safe_fields->>'event'='reclaimed')=1
          AND count(*) FILTER (WHERE safe_fields->>'event'='activated')=1
          FROM audit_events WHERE action='agent.certificate.renewal'`, &activated)
		return activated
	})
	if first := f.certificate().Leaf; first.SerialNumber.Cmp(issued.SerialNumber) != 0 {
		f.t.Fatal("the real agent received a second renewal certificate")
	}
	f.t.Log("갱신 응답 유실 뒤 실제 에이전트가 같은 serial 재수령, 발급·재수령·첫 Hello 인수 감사 각각 1건")
}

func (f *r2Fixture) leavePendingRenewal() *x509.Certificate {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	wire, checkpoint, head := f.authenticatedStream(ctx)
	defer func() { _ = wire.CloseResponse() }()
	csr := must(x509.CreateCertificateRequest(rand.Reader, new(x509.CertificateRequest), f.nodeKey))
	fingerprint := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	request := &agentwire.CertificateRenewal{
		CsrDer: csr, EnrollmentGeneration: 2, TrustGeneration: 1,
		ReportProof: &agentwire.ReportProof{
			SessionId: checkpoint.SessionId, AgentId: r2Agent, SessionChallenge: checkpoint.SessionChallenge,
			KeyId: hex.EncodeToString(fingerprint[:]), JournalCounter: head.Counter, ReportSequence: 1,
		},
	}
	request.ReportProof.Signature = ed25519.Sign(f.nodeKey, must(agentwire.SigningInput(request)))
	check(f.t, wire.Send(request))
	result := must(receiveAgent[*agentwire.CertificateResult](wire))
	cert := must(x509.ParseCertificate(result.CertificateChainDer[0]))
	check(f.t, wire.CloseRequest())
	if _, err := wire.Receive(); err == nil {
		f.t.Fatal("renewal fixture stream did not close")
	}
	var unclaimed bool
	f.query(`SELECT count(*)=1 FROM agent_certificates WHERE agent_id=$1 AND activated_at IS NULL`, &unclaimed, r2Agent)
	if !unclaimed {
		f.t.Fatal("signer activated the certificate before a successful hello")
	}
	return cert
}

func (f *r2Fixture) assertHistoryFailover(socket string, stopAgent func(), stale testkit.PostgresStandby) {
	f.t.Helper()
	agentJournal := must(journal.Open(f.ctx, filepath.Join(f.root, "journal.db"), r2Agent))
	defer func() { check(f.t, agentJournal.Close()) }()
	f.wait("agent confirms signed ACK", func() bool {
		proof := must(agentJournal.Regression(f.ctx, &workcodec.HelloResult{TrustGeneration: 1, EnrollmentGeneration: 2}))
		return proof != nil && proof.LastReceiptSequence == 2
	})
	stopAgent()
	current := must(f.database.Standby(f.ctx, "current", true))
	f.switchDatabase(current)
	var counter int
	f.query("SELECT counter FROM agent_progress_checkpoints WHERE agent_id='"+r2Agent+"'", &counter)
	if counter != 2 {
		f.t.Fatalf("lossless standby changed confirmed counter to %d", counter)
	}
	f.assertReconnected(socket)
	f.t.Log("CH-26 물리 복제본 무손실 승격, 동일 DSN에서 ACK 2건 보존과 에이전트 정상 재연결 확인")

	f.switchDatabase(stale)
	f.startAgent(socket)
	f.wait("signer locks issuance after confirmed history regresses", func() bool {
		var held bool
		f.query("SELECT issuance_locked AND issuance_lock_reason='cp-history-regressed' FROM installations", &held)
		return held
	})
	var audited bool
	f.query(`SELECT count(*)=1 FROM installation_audit WHERE action='hold-history-regression' AND decision='allowed'
        AND safe_fields->>'source'='agent-hello' AND safe_fields->>'evidenceDigest' ~ '^[0-9a-f]{64}$'`, &audited)
	if !audited {
		f.t.Fatal("history regression was locked without its audit evidence")
	}
	f.assertOperationHistoryHold()
	f.assertSignerCannotClearHold()
	f.t.Log("CH-26 확인된 ACK 이전 물리 복제본 승격, 실제 에이전트 역행 감지, signer 잠금·감사와 해제 거부, API 읽기 저장소에서 Held(cp-history-regressed) 확인")
}

func (f *r2Fixture) assertOperationHistoryHold() {
	f.t.Helper()
	store := must(postgres.Open(f.ctx, f.dsns["api"], postgres.API, 1))
	defer store.Close()
	var material [32]byte
	rand.Read(material[:])
	key := secretvalue.New(material[:])
	defer key.Destroy()
	backend := must(postgres.NewIdentityStore(store, r2ID(r2Installation), key))
	principal := must(model.NewSubject(model.SubjectID(r2ID("00000000-0000-4000-8000-0000000000a1")), model.SubjectHuman))
	op, _, err := backend.ReadOperation(f.ctx, principal, model.ScopeRef{}, work.ID{}, r2ID(r2Operation))
	check(f.t, err)
	if op.Status != (model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonCPHistoryRegressed}) {
		f.t.Fatalf("API operation status after history regression = %+v", op.Status)
	}
}

func (f *r2Fixture) switchDatabase(standby testkit.PostgresStandby) {
	f.t.Helper()
	check(f.t, f.admin.Close(f.ctx))
	check(f.t, f.database.Switch(f.ctx, standby))
	f.admin = must(pgx.Connect(f.ctx, f.adminDSN))
	f.sql("SET search_path=codename,pg_catalog")
}

func (f *r2Fixture) assertReconnected(socket string) {
	f.t.Helper()
	var before string
	f.query("SELECT active_session_id::text FROM agent_progress_checkpoints WHERE agent_id='"+r2Agent+"'", &before)
	stop := f.startAgent(socket)
	defer stop()
	f.wait("new agent session after lossless promotion", func() bool {
		var current bool
		f.query(`SELECT NOT i.issuance_locked AND c.counter=2 AND c.active_session_id::text<>$1
            FROM installations i CROSS JOIN agent_progress_checkpoints c WHERE c.agent_id=$2`, &current, before, r2Agent)
		return current
	})
}

func (f *r2Fixture) assertSignerCannotClearHold() {
	f.t.Helper()
	conn := must(pgx.Connect(f.ctx, f.dsns["signer"]))
	defer func() { check(f.t, conn.Close(f.ctx)) }()
	_, err := conn.Exec(f.ctx, "SET ROLE codename_signer")
	check(f.t, err)
	_, err = conn.Exec(f.ctx, "SELECT set_config('app.installation_id',$1,false)", r2Installation)
	check(f.t, err)
	_, err = conn.Exec(f.ctx, "UPDATE codename.installations SET issuance_locked=false,issuance_lock_reason=NULL WHERE id=$1", r2Installation)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		f.t.Fatalf("signer cleared history hold: %v", err)
	}
}

func (f *r2Fixture) rejectInvalidReceipts() {
	f.t.Helper()
	f.sql("INSERT INTO agent_progress_checkpoints (org_id,agent_id,enrollment_generation,trust_generation,journal_instance,counter,journal_digest,active_session_id,observed_at) VALUES ($1,$2,2,1,$3,0,decode(repeat('00',32),'hex'),$3,now()) ON CONFLICT (org_id,agent_id) DO UPDATE SET active_session_id=excluded.active_session_id", r2Org, r2Agent, r2Session)
	var digest []byte
	f.query("SELECT work_digest FROM operation_steps", &digest)
	challenge := work.SessionChallenge(r2ID(r2Session))
	keyDigest := sha256.Sum256(f.nodeKey.Public().(ed25519.PublicKey))
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	check(f.t, err)
	base := &workcodec.Receipt{OperationId: r2Operation, AgentId: r2Agent, TargetId: r2Target, Sequence: 1, Attempt: 1,
		WorkDigest: digest, TrustGeneration: 1, EnrollmentGeneration: 2, LeaseFence: 1, ResourceGeneration: 1, ResourceFence: 1,
		ReceiptPhase: workcodec.Accepted, ReportProof: &workcodec.ReportProof{SessionId: r2Session, AgentId: r2Agent,
			KeyId: hex.EncodeToString(keyDigest[:]), SessionChallenge: challenge[:], JournalCounter: 1, ReportSequence: 1}}
	store := must(postgres.Open(f.ctx, f.dsns["gateway"], postgres.Gateway, 1))
	defer store.Close()
	for _, mode := range []string{"forged", "old-generation", "other-node", "invalid-code"} {
		message := workcodec.Clone(base)
		key := f.nodeKey
		switch mode {
		case "old-generation":
			message.EnrollmentGeneration = 1
		case "other-node":
			message.AgentId = "00000000-0000-4000-8000-0000000000b6"
			message.ReportProof.AgentId = message.AgentId
			key = otherKey
		case "invalid-code":
			message.Code = "invalid"
		}
		message.ReportProof.Signature = ed25519.Sign(key, must(workcodec.SigningInput(message)))
		if mode == "forged" {
			message.ReportProof.Signature[0] ^= 1
		}
		check(f.t, store.InsertReceipt(f.ctx, r2ID(r2Org), must(workcodec.Canonical(message))))
	}
	f.wait("four invalid receipt denials", func() bool {
		var denied int
		f.query("SELECT count(*) FROM audit_events WHERE action='agent.receipt' AND result='denied'", &denied)
		return denied == 4
	})
	var proofs, progressed int
	f.query("SELECT count(*) FROM work_receipts", &proofs)
	f.query("SELECT count(*) FROM operation_steps WHERE completed_at IS NOT NULL", &progressed)
	if proofs != 0 || progressed != 0 {
		f.t.Fatalf("invalid receipts persisted=%d advanced=%d", proofs, progressed)
	}
	f.sql("DELETE FROM agent_progress_checkpoints")
	f.t.Log("위조·이전 세대·다른 노드·잘못된 결과 코드 영수증 4건 거부, 단계 전진 0건")
}

func (f *r2Fixture) checkDatabaseGrants() {
	f.t.Helper()
	for role, sql := range map[string]string{"api": "SELECT * FROM codename_queue.river_job", "worker": "UPDATE agents SET revoked_at=now()",
		"gateway": "SELECT * FROM receipt_inbox", "signer": "SELECT * FROM secret_payloads"} {
		conn := must(pgx.Connect(f.ctx, f.dsns[role]))
		_, err := conn.Exec(f.ctx, "SET ROLE "+pgx.Identifier{"codename_" + role}.Sanitize())
		check(f.t, err)
		_, err = conn.Exec(f.ctx, "SET search_path=codename,pg_catalog")
		check(f.t, err)
		_, err = conn.Exec(f.ctx, sql)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			f.t.Fatalf("role boundary %s: %v", role, err)
		}
		check(f.t, conn.Close(f.ctx))
	}
	f.t.Log("제품 DB 로그인 역할 경계 4건 거부")
}

func (f *r2Fixture) measureRSS() {
	f.t.Helper()
	var peak int
	for range 5 {
		var total int
		for role, name := range f.roles {
			status := f.docker("exec", name, "cat", "/proc/1/status")
			_, value, found := strings.Cut(status, "VmRSS:")
			if !found {
				f.t.Fatalf("%s: missing VmRSS", role)
			}
			rss := must(strconv.Atoi(strings.Fields(value)[0]))
			total += rss
		}
		peak = max(total, peak)
		time.Sleep(300 * time.Millisecond)
	}
	f.t.Logf("QR-11 CP 실제 네 역할 유휴 VmRSS 합계 최고 %.2f MiB (%d KiB)", float64(peak)/1024, peak)
	if peak > 200*1024 {
		f.t.Fatal("QR-11 CP RSS exceeds budget")
	}
}

func (f *r2Fixture) wait(label string, probe func() bool) {
	f.t.Helper()
	f.waitWithin(20*time.Second, label, probe)
}

func (f *r2Fixture) waitWithin(limit time.Duration, label string, probe func() bool) {
	f.t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) && f.ctx.Err() == nil {
		if probe() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	if label == "signer signature and worker proposal" {
		var attempt int
		var errors []byte
		f.query("SELECT coalesce(max(attempt),0) FROM operation_steps", &attempt)
		f.query("SELECT coalesce(jsonb_agg(errors),'[]') FROM codename_queue.river_job", &errors)
		f.t.Logf("worker attempt=%d River errors=%s", attempt, errors)
		f.debugSigningEvidence()
	}
	f.t.Fatalf("timeout: %s", label)
}

func (f *r2Fixture) debugSigningEvidence() {
	f.t.Helper()
	store, err := postgres.Open(f.ctx, f.dsns["signer"], postgres.Signer, 1)
	if err != nil {
		f.t.Logf("signer PG: %v", err)
		return
	}
	defer store.Close()
	err = store.InSigningStep(f.ctx, r2ID(r2Installation), ports.StepKey{
		OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(r2Operation)), TrustGeneration: 1,
	}, func(tx *postgres.SigningStepTx) error {
		row, err := tx.Evidence(f.ctx)
		if err != nil {
			return err
		}
		agent := tx.Agent(row.Agent)
		if _, err := agent.Identity(f.ctx); err != nil {
			return err
		}
		_, err = agent.SigningKey(f.ctx, "work-test", 1)
		return err
	})
	var sqlErr *pgconn.PgError
	if errors.As(err, &sqlErr) {
		f.t.Logf("signing evidence: %v (%s %s)", err, sqlErr.Code, sqlErr.Message)
	} else {
		f.t.Logf("signing evidence: %v", err)
	}
}

func (f *r2Fixture) docker(args ...string) string {
	f.t.Helper()
	out, err := execargv.RunProductFixtureDocker(f.ctx, args...)
	if err != nil {
		f.t.Fatalf("process failed: %v: %s", err, out)
	}
	return string(out)
}

func (f *r2Fixture) sql(stmt string, args ...any) {
	f.t.Helper()
	_, err := f.admin.Exec(f.ctx, stmt, args...)
	check(f.t, err)
}

func (f *r2Fixture) query(stmt string, out any, args ...any) {
	f.t.Helper()
	check(f.t, f.admin.QueryRow(f.ctx, stmt, args...).Scan(out))
}

func (f *r2Fixture) write(name string, body []byte, mode os.FileMode) {
	f.t.Helper()
	check(f.t, os.WriteFile(filepath.Join(f.root, name), body, mode))
	check(f.t, os.Chmod(filepath.Join(f.root, name), mode))
}

func (f *r2Fixture) mkdir(path string, mode os.FileMode) {
	f.t.Helper()
	check(f.t, os.Mkdir(filepath.Join(f.root, path), mode.Perm()))
	check(f.t, os.Chmod(filepath.Join(f.root, path), mode))
}

func (f *r2Fixture) source(path string) string {
	f.t.Helper()
	return string(must(os.ReadFile(path)))
}

func r2ID(s string) work.ID { return must(work.ParseID(s)) }
func r2PEM(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func (f *r2Fixture) writeProductSignerReference() {
	f.t.Helper()
	var holder, operation string
	var token, sequence int64
	var expires time.Time
	var digest []byte
	check(f.t, f.admin.QueryRow(f.ctx, `
SELECT lease_holder::text,operation_id::text,lease_fence::bigint,attempt::bigint,lease_expires_at,work_digest::bytea
FROM operation_steps WHERE step_no=0`).Scan(&holder, &operation, &token, &sequence, &expires, &digest))
	if token <= 0 || sequence != 1 || len(digest) != 32 {
		f.t.Fatal("expected a live unsigned step")
	}
	key := ports.StepKey{OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(operation)),
		HolderID: r2ID(holder), TrustGeneration: 1}
	ref := ports.ApprovedStepRef{Key: key, Fence: ports.LeaseFence{
		Key: key, Token: work.ResourceFence(token), Attempt: 1, ExpiresAt: expires, WorkDigest: work.Digest(digest),
	}}
	f.write("reference.json", must(json.Marshal(ref)), 0o444)
}

func (f *r2Fixture) checkProductSignerHolds() {
	f.t.Helper()
	for _, lock := range []string{
		"UPDATE installations SET restore_locked=true",
		"UPDATE installations SET issuance_locked=true,issuance_lock_reason='cp-history-regressed'",
	} {
		f.sql(lock)
		f.probeProductSigner("deny")
		var signed int
		f.query("SELECT count(*) FROM signed_envelopes", &signed)
		if signed != 0 {
			f.t.Fatal("locked signer wrote an envelope")
		}
		f.sql("UPDATE installations SET restore_locked=false,issuance_locked=false,issuance_lock_reason=NULL")
	}
	f.probeProductSigner("allow")
	f.t.Log("QA16-004 실제 signer IPC가 복구·역행 잠금에서 각각 서명 0건, 같은 리스의 잠금 해제 대조군 서명 1건")
}

func (f *r2Fixture) probeProductSigner(expect string) {
	f.t.Helper()
	f.docker("run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--user", "21001:21001", "--group-add", strconv.Itoa(os.Getegid()),
		"-e", "CN_R2I_SIGNER_PROBE="+expect, "-e", "CN_R2D_PEER_UID="+strconv.Itoa(os.Geteuid()),
		"-v", f.root+"/ipc:/sockets:ro", "-v", f.root+"/reference.json:/fixture/reference.json:ro",
		"-v", f.root+"/signer-probe.test:/signer-probe:ro",
		"--entrypoint", "/signer-probe", roleImage, "-test.run=^TestProductSignerProbe$", "-test.timeout=10s")
}
