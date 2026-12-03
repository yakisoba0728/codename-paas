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
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
)

const (
	cpRSSLimitKiB           = 200 * 1024
	cpPostgresRSSLimitKiB   = 256 * 1024
	cpAPIRegressionLimitKiB = 16 * 1024
	cpSampleCount           = 5
	cpSampleInterval        = 300 * time.Millisecond
)

type cpRSSPeak struct {
	totalKiB, apiKiB, postgresKiB int64
}

func (peak *cpRSSPeak) add(sample cpRSSPeak) {
	peak.totalKiB = max(peak.totalKiB, sample.totalKiB)
	peak.apiKiB = max(peak.apiKiB, sample.apiKiB)
	peak.postgresKiB = max(peak.postgresKiB, sample.postgresKiB)
}

func cpRSSVerdict(operational bool, windows [3]cpRSSPeak) (reason string, failures []string) {
	for i, window := range windows {
		if window.totalKiB > cpRSSLimitKiB {
			reason = "rss_budget_exceeded"
			if !operational {
				reason = "rss_lower_bound_exceeded"
			}
			failures = append(failures, fmt.Sprintf("%c CP VmRSS %d KiB > %d KiB", 'A'+i, window.totalKiB, cpRSSLimitKiB))
		}
		if window.postgresKiB > cpPostgresRSSLimitKiB {
			if reason == "" {
				reason = "postgres_rss_budget_exceeded"
			}
			failures = append(failures, fmt.Sprintf("%c PostgreSQL VmRSS %d KiB > %d KiB", 'A'+i, window.postgresKiB, cpPostgresRSSLimitKiB))
		}
	}
	if increase := windows[1].apiKiB - windows[0].apiKiB; increase > cpAPIRegressionLimitKiB {
		if reason == "" {
			reason = "api_rss_regression"
		}
		failures = append(failures, fmt.Sprintf("B−A API VmRSS %d KiB > %d KiB", increase, cpAPIRegressionLimitKiB))
	}
	return reason, failures
}

func TestPerformanceOnboarding(t *testing.T) {
	t.Setenv("CN_TEST_API_COVERDIR", "")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOFLAGS", strings.TrimSpace(os.Getenv("GOFLAGS")+" -trimpath -buildvcs=false"))
	gcPolicy, memoryLimit := os.Getenv("GOGC"), os.Getenv("GOMEMLIMIT")
	t.Setenv("GODEBUG", strings.Trim(os.Getenv("GODEBUG")+",gctrace=1", ","))
	traceDir := t.TempDir()
	t.Setenv("CN_TEST_CP_TRACE_DIR", traceDir)
	t.Logf("PERF_CP_BUILD CGO_ENABLED=0 GOFLAGS=%q coverage=false GOGC=%q GOMEMLIMIT=%q gctrace=1",
		os.Getenv("GOFLAGS"), gcPolicy, memoryLimit)
	audit := &cpAudit{}
	var cold, used cpWindow
	defer func() {
		for _, window := range []*cpWindow{&cold, &used} {
			if !window.begin.IsZero() && window.end.IsZero() {
				window.end = time.Now()
			}
		}
		for _, event := range audit.violations(cold, used) {
			raw, err := json.Marshal(event)
			require(t, err)
			t.Errorf("PERF_CP_INVALID %s", raw)
		}
	}()

	ctx, dsn, dbPID := testkit.PostgresWithPID(t, 285*time.Second)
	admin := connectTraced(t, ctx, dsn, audit)
	proc, err := os.OpenRoot("/proc")
	require(t, err)
	defer func() { require(t, proc.Close()) }()
	observer := cpObserver{proc: proc, dbPID: dbPID, audit: audit, gcPolicy: gcPolicy, memoryLimit: memoryLimit}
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
	var windows [3]cpRSSPeak
	testAPIProcessWithHooks(t, ctx, admin, root, dsns, false, func(f *apiFixture, installation work.ID) {
		for _, client := range []*http.Client{f.local, f.management} {
			client.Transport = cpAuditedTransport{client.Transport, audit}
		}
		pids, operational = startCPMeasurementRoles(t, admin, f, installation, dsns, audit, func(stop func()) {
			roleStops = append(roleStops, stop)
		})
		cold.begin = time.Now()
		windows[0] = observer.sampleWindow(t, ctx, pids, "A", cold.begin, 2*time.Second)
		cold.end = time.Now()
	}, func(f *apiFixture, _, _ work.ID, _ []byte) {
		lastResponse := loginForCPMeasurement(t, f)
		t.Logf("PERF_CP_LAST_RESPONSE received_at=%s", lastResponse.UTC().Format(time.RFC3339Nano))
		used.begin = lastResponse
		windows[1] = observer.sampleWindow(t, ctx, pids, "B", used.begin, 10*time.Second)
		windows[2] = observer.sampleWindow(t, ctx, pids, "C", used.begin, 200*time.Second)
		used.end = time.Now()
		for role := range pids {
			recordCPGC(t, traceDir, role, used.begin, used.end)
		}
		t.Logf("PERF_CP_RESULT operational=%t roles=%d a_peak_kib=%d b_peak_kib=%d c_peak_kib=%d "+
			"postgres_a_peak_kib=%d postgres_b_peak_kib=%d postgres_c_peak_kib=%d api_b_minus_a_kib=%d",
			operational, len(pids), windows[0].totalKiB, windows[1].totalKiB, windows[2].totalKiB,
			windows[0].postgresKiB, windows[1].postgresKiB, windows[2].postgresKiB, windows[1].apiKiB-windows[0].apiKiB)
		if reason, failures := cpRSSVerdict(operational, windows); reason != "" {
			t.Logf("PERF_QR_FAILURE QR-11 %s", reason)
			t.Fatalf("QR-11 %s: %s", reason, strings.Join(failures, ", "))
		}
	})
}

func loginForCPMeasurement(t *testing.T, f *apiFixture) time.Time {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step),
	}, 200, &session)
	return f.call(t, false, "GET", "/api/v1/access", session.SessionToken, nil, 200, &server.AccessStatus{})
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

func startCPMeasurementRoles(t *testing.T, admin *pgx.Conn, f *apiFixture, installation work.ID, dsns map[string]string, audit *cpAudit, rememberStop func(func())) (map[string]int, bool) {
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
		client := &http.Client{Transport: cpAuditedTransport{transport, audit}, Timeout: 500 * time.Millisecond}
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

var gcTraceLine = regexp.MustCompile(`^gc [0-9]+ @`)

func recordCPGC(t *testing.T, traceDir, role string, begin, end time.Time) {
	t.Helper()
	trace := cpTrace(t, traceDir, role)
	count := 0
	for line := range strings.SplitSeq(string(trace), "\n") {
		stamp, message, ok := strings.Cut(line, "\t")
		if !ok || !gcTraceLine.MatchString(message) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, stamp)
		require(t, err)
		if !at.Before(begin) && !at.After(end) {
			count++
		}
	}
	t.Logf("PERF_CP_GC role=%s post_response_count=%d", role, count)
}

type cpObserver struct {
	proc                  *os.Root
	dbPID                 int
	audit                 *cpAudit
	gcPolicy, memoryLimit string
}

func (observer cpObserver) sampleWindow(t *testing.T, ctx context.Context, pids map[string]int,
	window string, anchor time.Time, delay time.Duration,
) cpRSSPeak {
	t.Helper()
	var peak cpRSSPeak
	for sample := range cpSampleCount {
		slot := anchor.Add(delay + time.Duration(sample)*cpSampleInterval)
		waitUntil(t, ctx, slot)
		start := time.Now()
		if os.Getenv("GOGC") != observer.gcPolicy {
			observer.audit.record(cpGOGCChange, start)
		}
		if os.Getenv("GOMEMLIMIT") != observer.memoryLimit {
			observer.audit.record(cpMemoryLimitChange, start)
		}
		value, completed := observer.memorySample(t, pids, window, sample+1, start.Sub(anchor))
		peak.add(value)
		if !completed.Before(slot.Add(cpSampleInterval)) {
			observer.audit.record(cpSlotOverrun, completed)
		}
	}
	return peak
}

func (observer cpObserver) memorySample(t *testing.T, pids map[string]int,
	window string, sample int, idle time.Duration,
) (cpRSSPeak, time.Time) {
	t.Helper()
	type memory struct {
		RSSKiB int64 `json:"rss_kib"`
		PSSKiB int64 `json:"pss_kib"`
	}
	rows, err := readCPProc(observer.proc)
	require(t, err)
	roles := make(map[string]memory, len(pids))
	var sum memory
	missingPSS := 0
	for role, pid := range pids {
		if rows[pid].rssKiB <= 0 {
			t.Fatalf("역할 %s의 VmRSS를 수집하지 못함", role)
		}
		var value memory
		for _, member := range cpProcessTree(rows, pid) {
			value.RSSKiB += rows[member].rssKiB
			pss, err := cpProcPSS(observer.proc, member)
			if err != nil {
				missingPSS++
			}
			value.PSSKiB += pss
		}
		roles[role] = value
		sum.RSSKiB += value.RSSKiB
		sum.PSSKiB += value.PSSKiB
	}
	dbRSS := cpPostgresRSS(rows, observer.dbPID)
	completed := time.Now()
	if dbRSS <= 0 {
		t.Fatal("PostgreSQL VmRSS 표본을 수집하지 못함")
	}
	load, err := os.ReadFile("/proc/loadavg")
	require(t, err)
	body, err := json.Marshal(roles)
	require(t, err)
	t.Logf("PERF_CP_SAMPLE window=%s sample=%d idle_s=%.3f roles=%s rss_kib=%d pss_kib=%d pss_missing=%d postgres_rss_kib=%d load=%q",
		window, sample, idle.Seconds(), body, sum.RSSKiB, sum.PSSKiB, missingPSS, dbRSS, strings.TrimSpace(string(load)))
	return cpRSSPeak{totalKiB: sum.RSSKiB, apiKiB: roles["api"].RSSKiB, postgresKiB: dbRSS}, completed
}
