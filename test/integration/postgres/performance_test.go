//go:build integration && linux && cpperformance

package postgres_test

import (
	"bytes"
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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

const cpRSSLimitKiB = 200 * 1024

func TestPerformanceOnboarding(t *testing.T) {
	t.Setenv("CN_TEST_API_COVERDIR", "")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOFLAGS", strings.TrimSpace(os.Getenv("GOFLAGS")+" -trimpath -buildvcs=false"))
	t.Setenv("GOGC", "100")
	t.Setenv("GOMEMLIMIT", "off")
	t.Setenv("GODEBUG", "gctrace=1")
	traceDir := t.TempDir()
	t.Setenv("CN_TEST_CP_TRACE_DIR", traceDir)
	t.Logf("PERF_CP_BUILD CGO_ENABLED=0 GOFLAGS=%q coverage=false GOGC=100 GOMEMLIMIT=off", os.Getenv("GOFLAGS"))

	ctx, dsn := testkit.PostgresWithTimeout(t, 285*time.Second)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	migration := migrationEnv(t, dsns["migrator"], "codename_migrator")
	require(t, runCommand(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", migration,
		"-dir", filepath.Join(root, "db/migrations"), "-table", "codename_migrations.goose_db_version", "up"))

	var roleStops []func()
	defer func() {
		for _, stop := range slices.Backward(roleStops) {
			stop()
		}
	}()
	var pids map[string]int
	var operational bool
	var coldPeak int64
	testAPIProcessWithHooks(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation work.ID) {
		pids, operational = startCPMeasurementRoles(t, admin, f, installation, dsns, func(stop func()) {
			roleStops = append(roleStops, stop)
		})
		// Give initialized listeners and DB pools an idle period before sampling.
		waitUntil(t, ctx, time.Now().Add(2*time.Second))
		coldPeak = cpMemorySample(t, pids, "cold-idle", 2*time.Second)
	}, func(f *apiFixture, _, _ work.ID, _ []byte) {
		loginForCPMeasurement(t, f)
		apiTraceStart := len(cpTrace(t, traceDir, "api"))
		workerTraceStart := len(cpTrace(t, traceDir, "worker"))
		idleSince := time.Now()
		var loginPeak int64
		for _, after := range []time.Duration{time.Minute, 2 * time.Minute, 3 * time.Minute, 210 * time.Second} {
			waitUntil(t, ctx, idleSince.Add(after))
			loginPeak = max(loginPeak, cpMemorySample(t, pids, "after-login-idle", time.Since(idleSince)))
		}
		gcObserved := cpObservedGC(t, traceDir, "api", apiTraceStart)
		cpObservedGC(t, traceDir, "worker", workerTraceStart)
		t.Logf("PERF_CP_RESULT operational=%t roles=%d cold_peak_kib=%d post_login_peak_kib=%d limit_kib=%d",
			operational, len(pids), coldPeak, loginPeak, cpRSSLimitKiB)
		if peak := max(coldPeak, loginPeak); peak > cpRSSLimitKiB {
			t.Log("PERF_QR_FAILURE QR-11 rss_lower_bound_exceeded")
			t.Fatalf("QR-11 관측한 %d개 역할의 RSS 합계 %d KiB, 한도 %d KiB", len(pids), peak, cpRSSLimitKiB)
		}
		if operational && !gcObserved {
			t.Log("PERF_QR_FAILURE QR-11 no_gc_in_post_login_window")
			t.Fatal("QR-11 로그인 후 210초 창에서 API GC를 관측하지 못함")
		}
	})
}

func loginForCPMeasurement(t *testing.T, f *apiFixture) {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step),
	}, 200, &session)
	f.call(t, false, "GET", "/api/v1/access", session.SessionToken, nil, 200, &server.AccessStatus{})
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

func startCPMeasurementRoles(t *testing.T, admin *pgx.Conn, f *apiFixture, installation work.ID, dsns map[string]string, rememberStop func(func())) (map[string]int, bool) {
	t.Helper()
	symbols, err := execargv.RunProductFixtureGo(f.ctx, "tool", "nm", f.binary)
	require(t, err)
	operational := bytes.Contains(symbols, []byte("/internal/cp/bootstrap.runProductRole"))
	pids := map[string]int{"api": f.apiPID}
	root, err := os.MkdirTemp("/tmp", "cn-cp-rss-")
	require(t, err)
	t.Cleanup(func() { require(t, os.RemoveAll(root)) })

	writePrivate := func(name string, body []byte) string {
		path := filepath.Join(root, name)
		require(t, os.WriteFile(path, body, 0o600))
		return path
	}
	start := func(role string, env []string) {
		process, stop := startRoleBinary(t, f.ctx, f.binary, role, env)
		rememberStop(stop)
		pids[role] = process.Pid
	}
	workerDSN := writePrivate("worker.dsn", []byte(dsns["worker"]))
	if operational {
		migrateFixtureQueue(t, f.ctx, admin, installation)
		peerUID := uint32(65534)
		if os.Geteuid() == 65534 {
			peerUID = 65533
		}
		cfg := cpRoleConfig{
			Installation: installation, WorkerPrincipal: newFixtureID(t),
			WorkerSocket:  cpRoleSocket{filepath.Join(root, "work.sock"), peerUID},
			GatewaySocket: cpRoleSocket{filepath.Join(root, "agent.sock"), peerUID},
			Listen:        freeCPAddress(t, f.ctx), EnrollmentListen: freeCPAddress(t, f.ctx),
			SigningKeyID:       "rss-fixture",
			SigningSeed:        writePrivate("signing.seed", randomCPSeed(t)),
			EnrollmentTokenKey: writePrivate("enrollment.seed", randomCPSeed(t)),
		}
		cfg.NodeCA, cfg.NodeCAKey, cfg.TLSKey = cpTLSFiles(t, writePrivate)
		cfg.TLSCertificate = cfg.NodeCA
		configs := []struct {
			role   string
			config cpRoleConfig
		}{
			{"signer", cpRoleConfig{Installation: installation, NodeCA: cfg.NodeCA, NodeCAKey: cfg.NodeCAKey,
				SigningKeyID: cfg.SigningKeyID, SigningSeed: cfg.SigningSeed, EnrollmentTokenKey: cfg.EnrollmentTokenKey,
				WorkerSocket: cfg.WorkerSocket, GatewaySocket: cfg.GatewaySocket}},
			{"gateway", cpRoleConfig{Installation: installation, Listen: cfg.Listen, EnrollmentListen: cfg.EnrollmentListen,
				TLSCertificate: cfg.TLSCertificate, TLSKey: cfg.TLSKey, NodeCA: cfg.NodeCA, GatewaySocket: cfg.GatewaySocket}},
			{"worker", cpRoleConfig{Installation: installation, WorkerPrincipal: cfg.WorkerPrincipal, WorkerSocket: cfg.WorkerSocket}},
		}
		for _, item := range configs {
			item.config.DatabaseDSNFile = writePrivate(item.role+".role-dsn", []byte(dsns[item.role]))
			body, err := json.Marshal(item.config)
			require(t, err)
			start(item.role, []string{"CODENAME_ROLE_CONFIG=" + writePrivate(item.role+".json", body)})
		}
		waitCPReady(t, f.ctx, "signer sockets", func(_ context.Context) bool {
			return isCPSocket(cfg.WorkerSocket.Path) && isCPSocket(cfg.GatewaySocket.Path)
		})
		pair, err := tls.LoadX509KeyPair(cfg.TLSCertificate, cfg.TLSKey)
		require(t, err)
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		require(t, err)
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair},
		}}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: 500 * time.Millisecond}
		waitCPReady(t, f.ctx, "gateway listeners", func(ctx context.Context) bool {
			return cpHTTPReady(ctx, client, "https://"+cfg.Listen) && cpHTTPReady(ctx, client, "https://"+cfg.EnrollmentListen)
		})
	} else {
		t.Log("PERF_CP_SCOPE 운영 경로 미조립: gateway·signer 제외")
		start("worker", []string{"CODENAME_INSTALLATION_ID=" + installation.String(), "CODENAME_DATABASE_DSN_FILE=" + workerDSN})
	}
	waitCPReady(t, f.ctx, "worker PostgreSQL connection", func(ctx context.Context) bool {
		var ready bool
		err := admin.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE usename = 'worker_login' AND datname = current_database())").Scan(&ready)
		return err == nil && ready
	})
	waitCPReady(t, f.ctx, "API management listener", func(ctx context.Context) bool {
		return cpHTTPReady(ctx, f.management, f.origin)
	})
	return pids, operational
}

func randomCPSeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	return seed
}

func cpTLSFiles(t *testing.T, write func(string, []byte) string) (string, string, string) {
	t.Helper()
	seed := randomCPSeed(t)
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

func freeCPAddress(t *testing.T, ctx context.Context) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	return address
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

func waitUntil(t *testing.T, ctx context.Context, at time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(at))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
}

func cpTrace(t *testing.T, traceDir, role string) []byte {
	t.Helper()
	root, err := os.OpenRoot(traceDir)
	require(t, err)
	defer func() { require(t, root.Close()) }()
	trace, err := root.ReadFile(role + ".log")
	require(t, err)
	return trace
}

func cpObservedGC(t *testing.T, traceDir, role string, windowStart int) bool {
	t.Helper()
	trace := cpTrace(t, traceDir, role)
	if windowStart > len(trace) {
		t.Fatal("GC trace was truncated during the observation window")
	}
	stamps := regexp.MustCompile(`(?m)^(GC forced
)?gc [0-9]+ @([0-9.]+)s `).FindAllSubmatch(trace[windowStart:], -1)
	if len(stamps) == 0 {
		t.Logf("PERF_CP_GC role=%s post_login_count=0", role)
		return false
	}
	latest := stamps[len(stamps)-1]
	seconds, err := strconv.ParseFloat(string(latest[2]), 64)
	require(t, err)
	t.Logf("PERF_CP_GC role=%s post_login_count=%d elapsed_since_start_s=%.3f forced=%t",
		role, len(stamps), seconds, len(latest[1]) != 0)
	return true
}

func cpMemorySample(t *testing.T, pids map[string]int, phase string, idle time.Duration) int64 {
	t.Helper()
	type memory struct {
		RSSKiB int64 `json:"rss_kib"`
		PSSKiB int64 `json:"pss_kib"`
	}
	roles := make(map[string]memory, len(pids))
	var sum memory
	for role, pid := range pids {
		rss, err := testkit.ProcMemoryKiB(pid, "status", "VmRSS")
		require(t, err)
		pss, err := testkit.ProcMemoryKiB(pid, "smaps_rollup", "Pss")
		require(t, err)
		roles[role] = memory{rss, pss}
		sum.RSSKiB += rss
		sum.PSSKiB += pss
	}
	load, err := os.ReadFile("/proc/loadavg")
	require(t, err)
	body, err := json.Marshal(roles)
	require(t, err)
	t.Logf("PERF_CP_SAMPLE phase=%s idle_s=%.3f roles=%s rss_kib=%d pss_kib=%d load=%q",
		phase, idle.Seconds(), body, sum.RSSKiB, sum.PSSKiB, strings.TrimSpace(string(load)))
	return sum.RSSKiB
}
