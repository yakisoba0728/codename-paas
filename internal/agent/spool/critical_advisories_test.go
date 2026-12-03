package spool

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/redact"
)

func TestCriticalAdvisoryLogRedaction(t *testing.T) {
	const control = "backup upload to s3.example.test/offsite completed"
	for _, tc := range []struct{ id, canary, line string }{
		{"GHSA-56qv-89fq-3h2q", "synthetic-56qv", "upload to https://backup-key:synthetic-56qv@s3.example.test/offsite failed"},
		{"GHSA-7h26-hg47-p9hx", "synthetic-7h26", "gitops push rejected Authorization: Bearer synthetic-7h26"},
		{"GHSA-9889-w3j8-rm22", "synthetic-9889", "credential lookup password=synthetic-9889"},
		{"GHSA-9932-qg8x-pr32", "synthetic-9932", "database url postgres://app:synthetic-9932@db.example.test/app"},
		{"GHSA-ggrr-wrvr-x83v", "synthetic-ggrr", "clone copied secret: synthetic-ggrr"},
		{"GHSA-qqrq-r9h4-x6wp", "synthetic-qqrq", "deploy adapter token=synthetic-qqrq"},
		{"GHSA-qwxj-qch7-whpc", "synthetic-qwxj", "server credential api_key=synthetic-qwxj"},
		{"GHSA-w9cp-jqfw-4xj9", "synthetic-w9cp", "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-w9cp\n-----END OPENSSH PRIVATE KEY-----"},
		{"GHSA-wg8x-cgq4-vjxj", "synthetic_wg8x", "enrollment used cdn_ci_synthetic_wg8x"},
		{"GHSA-wx75-vxph-2m2f", "synthetic_wx75", "provider response github_pat_synthetic_wx75"},
	} {
		t.Run("CT-SEC-01/"+tc.id, func(t *testing.T) {
			queue := openTest(t, filepath.Join(t.TempDir(), "spool"))
			start := checkpoint(t, queue)
			appendLogs(t, queue, Input{At: testTime, Text: control}, Input{At: testTime, Text: tc.line})
			page, err := queue.Read(start, MaxBatch)
			if err != nil || len(page.Entries) != 2 || page.Entries[0].Text != control {
				t.Fatalf("control log entry = %+v, %v", page.Entries, err)
			}
			stored := page.Entries[1].Text
			if strings.Contains(stored, tc.canary) || !strings.Contains(stored, redact.Mask) {
				t.Fatalf("credential entry stored as %q", stored)
			}
			data, err := queue.root.ReadFile(snapshotFile)
			if err != nil || bytes.Contains(data, []byte(tc.canary)) {
				t.Fatalf("spool snapshot contains the credential or could not be read: %v", err)
			}
			t.Logf("credential stored as %q; canary absent from spool snapshot", stored)
		})
	}
}

func TestCriticalAdvisorySpoolDirectory(t *testing.T) {
	t.Run("CT-VOL-01/GHSA-87rx-r765-9c93", func(t *testing.T) {
		checkClose(t, openTest(t, filepath.Join(t.TempDir(), "spool")))
		cwd := t.TempDir()
		t.Chdir(cwd)
		for _, attempt := range []struct {
			path  string
			scope Scope
		}{
			{"stats/web", testScope},
			{filepath.Join(cwd, "stats"), Scope{Service: testScope.Service, Kind: Runtime}},
			{filepath.Join(cwd, "build"), Scope{Application: testScope.Application, Kind: 9}},
		} {
			if queue, err := Open(attempt.path, attempt.scope, MinBytes, redact.New()); !errors.Is(err, ErrConfig) || queue != nil {
				t.Fatalf("spool %q opened: %v", attempt.path, err)
			}
		}
		entries, err := os.ReadDir(cwd)
		if err != nil || len(entries) != 0 {
			t.Fatalf("rejected spool paths created %v: %v", entries, err)
		}
		t.Logf("relative and unscoped spool paths rejected with %v; no directory created", ErrConfig)
	})
}
