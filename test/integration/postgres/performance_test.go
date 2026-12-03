//go:build integration && linux

package postgres_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestPerformanceOnboarding(t *testing.T) {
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
		measureOnboarding(t, f, dsns["worker"], installation, started)
	})
}

func measureOnboarding(t *testing.T, f *apiFixture, dsn string, installation work.ID, started time.Time) {
	t.Helper()
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var session server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step),
	}, 200, &session)
	f.call(t, false, "GET", "/api/v1/access", session.SessionToken, nil, 200, &server.AccessStatus{})
	t.Logf("PERF_ONBOARDING_SECONDS %.6f", time.Since(started).Seconds())

	workerDSN := filepath.Join(filepath.Dir(f.binary), "worker-dsn")
	require(t, os.WriteFile(workerDSN, []byte(dsn), 0o600))
	pids := map[string]int{"api": f.apiPID}
	for _, role := range []string{"worker", "gateway", "signer"} {
		var env []string
		if role == "worker" {
			env = []string{"CODENAME_INSTALLATION_ID=" + installation.String(), "CODENAME_DATABASE_DSN_FILE=" + workerDSN}
		}
		process, stop := startRoleBinary(t, f.ctx, f.binary, role, env)
		defer stop()
		pids[role] = process.Pid
	}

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
