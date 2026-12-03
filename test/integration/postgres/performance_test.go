//go:build integration && linux

package postgres_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

func TestPerformanceOnboarding(t *testing.T) {
	t.Setenv("CN_TEST_API_COVERDIR", "")
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	started := time.Now()
	dsns := provision(t, ctx, admin, dsn)
	migration := migrationEnv(t, dsns["migrator"], "codename_migrator")
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migration,
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up"))
	testAPIProcessWith(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation, _ work.ID, _ []byte) {
		measureOnboarding(t, admin, f, dsns, installation, started)
	})
}

func measureOnboarding(t *testing.T, admin *pgx.Conn, f *apiFixture, dsns map[string]string, installation work.ID, started time.Time) {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step),
	}, 200, &session)
	f.call(t, false, "GET", "/api/v1/access", session.SessionToken, nil, 200, &server.AccessStatus{})
	t.Logf("PERF_ONBOARDING_SECONDS %.6f", time.Since(started).Seconds())

	pids, stop := startOnboardingRoles(t, admin, f, dsns, installation)
	defer stop()

	time.Sleep(2 * time.Second)
	var peak int64
	samples := make([]map[string]int64, 0, 5)
	for range 5 {
		sample := make(map[string]int64, 4)
		var total int64
		for role, pid := range pids {
			sample[role] = processRSS(t, pid)
			total += sample[role]
		}
		samples = append(samples, sample)
		peak = max(peak, total)
		time.Sleep(300 * time.Millisecond)
	}
	evidence, err := json.Marshal(samples)
	require(t, err)
	t.Logf("PERF_CP_RSS_KIB %s peak=%d", evidence, peak)
	if peak > 200*1024 {
		t.Fatalf("CP 네 프로세스의 유휴 RSS %d KiB가 200 MiB를 초과함", peak)
	}
}

type cpRoleConfig struct {
	Installation                              work.ID
	DatabaseDSNFile, Listen, EnrollmentListen string
	TLSCertificate, TLSKey, NodeCA, NodeCAKey string
	SigningSeed, SigningKeyID                 string
	EnrollmentTokenKey                        string
	WorkerPrincipal                           work.ID
	WorkerSocket, GatewaySocket               cpRoleSocket
}

type cpRoleSocket struct {
	Path    string
	PeerUID uint32
}

func startOnboardingRoles(t *testing.T, admin *pgx.Conn, f *apiFixture, dsns map[string]string, installation work.ID) (map[string]int, func()) {
	t.Helper()
	provisionFixtureRiver(t, f.ctx, dsns["migrator"], installation)
	dir := t.TempDir()
	require(t, os.Chmod(dir, 0o700))
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require(t, os.WriteFile(path, data, 0o600))
		return path
	}
	peerUID := uint32(65534)
	if os.Geteuid() == 65534 {
		peerUID = 65533
	}
	workerSocket := cpRoleSocket{Path: filepath.Join(dir, "work.sock"), PeerUID: peerUID}
	gatewaySocket := cpRoleSocket{Path: filepath.Join(dir, "agent.sock"), PeerUID: peerUID}
	nodeCA, nodeKey, tlsKey := cpTLSFiles(t, write)
	listen, enrollmentListen := loopbackAddress(t, f.ctx), loopbackAddress(t, f.ctx)
	configs := []struct {
		role   string
		config cpRoleConfig
	}{
		{"signer", cpRoleConfig{NodeCA: nodeCA, NodeCAKey: nodeKey, SigningKeyID: "onboarding-fixture",
			SigningSeed: write("signing.seed", randomCPSeed()), EnrollmentTokenKey: write("enrollment.seed", randomCPSeed()),
			WorkerSocket: workerSocket, GatewaySocket: gatewaySocket}},
		{"gateway", cpRoleConfig{Listen: listen, EnrollmentListen: enrollmentListen, TLSCertificate: nodeCA,
			TLSKey: tlsKey, NodeCA: nodeCA, GatewaySocket: gatewaySocket}},
		{"worker", cpRoleConfig{WorkerPrincipal: newFixtureID(t), WorkerSocket: workerSocket}},
	}
	pids := map[string]int{"api": f.apiPID}
	var stops []func()
	for _, item := range configs {
		item.config.Installation = installation
		item.config.DatabaseDSNFile = write(item.role+".dsn", []byte(dsns[item.role]))
		config, err := json.Marshal(item.config)
		require(t, err)
		process, stop := startRoleBinary(t, f.ctx, f.binary, item.role,
			[]string{"CODENAME_ROLE_CONFIG=" + write(item.role+".json", config)})
		stops = append(stops, stop)
		pids[item.role] = process.Pid
	}
	waitCPReady(t, f.ctx, "signer sockets", func(context.Context) bool {
		return isCPSocket(workerSocket.Path) && isCPSocket(gatewaySocket.Path)
	})
	waitOnboardingGateway(t, f.ctx, nodeCA, tlsKey, listen, enrollmentListen)
	waitCPReady(t, f.ctx, "worker PostgreSQL connection", func(ctx context.Context) bool {
		var ready bool
		err := admin.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = 'worker_login' AND datname = current_database())").Scan(&ready)
		return err == nil && ready
	})
	return pids, func() {
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
	}
}

func waitOnboardingGateway(t *testing.T, ctx context.Context, certificate, key, listen, enrollmentListen string) {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(certificate, key)
	require(t, err)
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	require(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair},
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 500 * time.Millisecond}
	waitCPReady(t, ctx, "gateway listeners", func(ctx context.Context) bool {
		return cpHTTPReady(ctx, client, "https://"+listen) && cpHTTPReady(ctx, client, "https://"+enrollmentListen)
	})
}

func randomCPSeed() []byte {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	return seed
}

func cpTLSFiles(t *testing.T, write func(string, []byte) string) (string, string, string) {
	t.Helper()
	seed := randomCPSeed()
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require(t, err)
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	require(t, err)
	defer clear(encodedKey)
	return write("node.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})),
		write("node.seed", seed), write("tls.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}))
}

func isCPSocket(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func cpHTTPReady(ctx context.Context, client *http.Client, address string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return false
	}
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = response.Body.Close()
	return true
}

func waitCPReady(t *testing.T, ctx context.Context, name string, ready func(context.Context) bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for !ready(ctx) {
		select {
		case <-ctx.Done():
			t.Fatalf("CP 준비 확인 실패 (%s): %v", name, ctx.Err())
		case <-ticker.C:
		}
	}
}

func processRSS(t *testing.T, pid int) int64 {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	require(t, err)
	for _, line := range strings.Split(string(data), "\n") {
		value, found := strings.CutPrefix(line, "VmRSS:")
		if found {
			kib, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(value, "kB")), 10, 64)
			require(t, err)
			if kib > 0 {
				return kib
			}
			break
		}
	}
	t.Fatalf("pid %d의 VmRSS를 수집하지 못함", pid)
	return 0
}
