//go:build integration

package routing_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/transport/egress"
)

// spoolRedactionAdvisories are the CT-SEC-01 cells. Each line carries the advisory's credential shape around a fresh
// canary; the unit fixture of internal/agent/spool masks the same lines.
var spoolRedactionAdvisories = []struct{ id, line string }{
	{"GHSA-56qv-89fq-3h2q", "upload to https://backup-key:%s@s3.example.test/offsite failed"},
	{"GHSA-7h26-hg47-p9hx", "gitops push rejected Authorization: Bearer %s"},
	{"GHSA-9889-w3j8-rm22", "credential lookup password=%s"},
	{"GHSA-9932-qg8x-pr32", "database url postgres://app:%s@db.example.test/app"},
	{"GHSA-ggrr-wrvr-x83v", "clone copied secret: %s"},
	{"GHSA-qqrq-r9h4-x6wp", "deploy adapter token=%s"},
	{"GHSA-qwxj-qch7-whpc", "server credential api_key=%s"},
	{"GHSA-w9cp-jqfw-4xj9", "-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----"},
	{"GHSA-wg8x-cgq4-vjxj", "enrollment used cdn_ci_%s"},
	{"GHSA-wx75-vxph-2m2f", "provider response github_pat_%s"},
}

// TestSpoolRedactionAdvisories binds the v0.1 runtime cells of CT-SEC-01 on the shipped edge agent. Defense map: the
// local collector's line enters the agent's runtime log source (log_sources.go) → spool.OpenEpoch with the agent's
// redactor (spool.go:152-153) = the first check specific to the advisory → persistent spool → signed log grant →
// gateway → CP ingest redaction (internal/cp/bootstrap/logs.go:200, defense in depth, not the cell's observation) →
// worker commit into logs.safe_text. Because the CP masks again and the agent trims a line once the CP commits it, the
// spool is read at the local acknowledgement, where the control line is still present verbatim. The check sits in the
// common agent core and the line is not runtime
// state, so the cells are (나) common: one runtime (the Docker edge) with issuance 0 and adapter calls 0. Each cell is a
// minimal pair on the same local socket: the control line arrives verbatim, the credential line differs only in its
// credential shape and must reach the control plane with the canary masked, and the canary must appear neither in
// the spool, the agent's output nor any stored log line.
func TestSpoolRedactionAdvisories(t *testing.T) {
	l := openLab(t)
	bridge := l.network("spool", true)
	backend := l.startDinDRouteBackend(bridge)
	keys := routeCertificates(t)
	db := openRouteDatabase(t, keys, backend)
	_, issuer := l.startACMEAuthorities(bridge)
	edge, storage := l.startACMETraefik(bridge, true)
	edgeIP := l.ip(edge)
	public := routeAgentProxy{directory: storage,
		listener:   l.forwardRoutePort(edgeIP + ":8443"),
		management: l.forwardRoutePort(edgeIP + ":" + managementPort),
	}
	tunnel, tunnelConfig := l.openRouteTunnel(bridge)
	_ = issuer
	connector := fixtureRouteConnector{tunnel: tunnel}
	gatewayAddress := db.startRouteControl(keys, bootstrap.RouteNetworkRuntime{Connector: connector})
	logs := l.startEdgeAgent(gatewayAddress, public, tunnelConfig, backend, keys, l.issuerPEM)
	db.waitForSpoolLog(logs)
	for _, tc := range spoolRedactionAdvisories {
		t.Run("CT-SEC-01/"+tc.id+"/v0.1 런타임", func(t *testing.T) {
			nonce := strings.ToLower(rand.Text())
			control := "backup upload to s3.example.test/offsite completed " + nonce
			stored, _, entry := db.spoolLine(t, logs, control)
			if stored != control {
				t.Fatalf("control line stored as %q, want it verbatim", stored)
			}
			// The spool snapshot taken at the local acknowledgement holds the control's entry verbatim, so the same
			// snapshot of the attack line observes the spool before the control plane's ACK trims it.
			if entry != control {
				t.Fatalf("the spool entry of the control line at the local acknowledgement is %q, want it verbatim", entry)
			}
			t.Logf("대조군: 평문 줄이 로컬 수집기 → 에이전트 spool(로컬 ack 시점 스냅숏에 평문) → CP logs에 그대로 저장됨")
			issued, edges := db.issuance(t), edgeState(t, storage)
			canary := "rc" + strings.ToLower(rand.Text()) + "x"
			line := fmt.Sprintf(tc.line, canary)
			stored, spooled, entry := db.spoolLine(t, logs, line)
			if bytes.Contains(spooled, []byte(canary)) {
				t.Fatal("the agent spool holds the canary at the local acknowledgement")
			}
			// The same snapshot holds the attack line's own entry, masked: the spool was read before the trim.
			if strings.Contains(entry, canary) || entry == line {
				t.Fatalf("the spool entry of the credential line is unmasked: %q", entry)
			}
			if strings.Contains(stored, canary) || stored == line {
				t.Fatalf("credential line stored unmasked: %q", stored)
			}
			t.Logf("공격: 같은 스냅숏의 spool 항목이 마스킹됨 %q, CP 저장 %q", entry, stored)
			db.absent(t, canary)
			absentFromDirectory(t, logs, canary)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if output, err := edgeLogs(ctx, l.agent); err != nil || bytes.Contains(output, []byte(canary)) {
				t.Fatalf("edge agent output carries the canary or is unreadable: %v", err)
			}
			reissued, current := db.issuance(t), edgeState(t, storage)
			if reissued != issued {
				t.Fatalf("a log line issued work: %s -> %s", issued, reissued)
			}
			if current != edges {
				t.Fatal("a log line changed the edge's Traefik configuration")
			}
			t.Logf("runtime dispatch: issued=%s=%s", issued, reissued)
			t.Logf("runtime effect D: state=%x=%x Docker 에지 에이전트 spool이 카나리를 가린 채 CP logs에 커밋, spool·에이전트 출력·logs 카나리 0, 에지 Traefik 구성 불변",
				edges, current)
		})
	}
}

// spoolLine sends one line as the local collector and returns the text the control plane committed for it, with the
// spool directory's contents read as soon as the agent acknowledged the line locally, before the control plane's
// commit lets the agent trim it, and the text of the line's own entry in that snapshot.
func (db *routeDatabase) spoolLine(t *testing.T, directory, text string) (string, []byte, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	var next int64
	check(t, db.admin.QueryRow(ctx, `SELECT coalesce((SELECT next_offset FROM log_spool_offsets
WHERE org_id=$1 AND agent_id=$2 AND spool_epoch=$3),0)`, edgeOrg, edgeAgent, edgeLogEpoch).Scan(&next))
	conn, err := egress.LabLocalConnection(ctx, filepath.Join(directory, "input.sock"))
	check(t, err)
	check(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	check(t, json.NewEncoder(conn).Encode([]map[string]any{{"At": time.Now(), "Text": text}}))
	localSpoolAck(t, conn)
	files := spoolFiles(t, directory)
	spooled := spoolSnapshot(files)
	entry := spoolEntry(t, directory, files, next)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		var stored string
		err := db.admin.QueryRow(ctx, `SELECT safe_text FROM logs WHERE org_id=$1 AND agent_id=$2 AND spool_epoch=$3
AND spool_offset=$4 AND application_id=$5 AND service_id=$6 AND stream_type='runtime'`,
			edgeOrg, edgeAgent, edgeLogEpoch, next, edgeApp, edgeService).Scan(&stored)
		if err == nil {
			return stored, spooled, entry
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("the line at spool offset %d did not reach the control plane: %v", next, err)
		}
	}
}

// issuance counts the operations, signing intents, signed envelopes and receipts of the installation.
func (db *routeDatabase) issuance(t *testing.T) string {
	t.Helper()
	var counts string
	check(t, db.admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM operations) || '/' || (SELECT count(*) FROM step_signing_intents)
|| '/' || (SELECT count(*) FROM signed_envelopes) || '/' || (SELECT count(*) FROM work_receipts)`).Scan(&counts))
	return counts
}

// absent requires no stored log line and no audit record to carry the canary.
func (db *routeDatabase) absent(t *testing.T, canary string) {
	t.Helper()
	var found int
	check(t, db.admin.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM logs WHERE strpos(safe_text,$1)>0)
+ (SELECT count(*) FROM audit_events WHERE strpos(audit_events::text,$1)>0)`, canary).Scan(&found))
	if found != 0 {
		t.Fatalf("%d stored rows carry the canary", found)
	}
}

// spoolSnapshot concatenates the files of one listing of the spool directory, the stage file of a commit in
// flight included.
func spoolSnapshot(files map[string][]byte) []byte {
	var all []byte
	for _, path := range slices.Sorted(maps.Keys(files)) {
		all = append(append(all, files[path]...), '\n')
	}
	return all
}

// spoolFiles reads every regular file under the spool directory in one walk. The agent writes a spool file through a
// temporary file that it renames, so a file listed by the walk can be gone when it is read; the walk then starts over
// so that the result is one whole listing of the directory with every listed file read, never a listing with a file
// skipped.
func spoolFiles(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	for range 20 {
		files, vanished := map[string][]byte{}, false
		check(t, filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || !entry.Type().IsRegular() {
				return err
			}
			data, err := os.ReadFile(path)
			if errors.Is(err, fs.ErrNotExist) {
				vanished = true
				return filepath.SkipAll
			}
			files[path] = data
			return err
		}))
		if !vanished {
			return files
		}
	}
	t.Fatalf("the spool directory %s changed during every read", directory)
	return nil
}

// spoolEntry returns the text of the one entry at offset in the committed spool file of a listing. A spool file is a
// binary header followed by one JSON entry per line, so the first entry shares its line with the header. The agent
// commits by writing the whole snapshot to spool.tmp and renaming it over spool (internal/agent/spool commit), so a
// listing taken while a commit is in flight also holds the next snapshot, with the same entry: that copy must carry
// the same text. No file may hold the offset twice.
func spoolEntry(t *testing.T, directory string, files map[string][]byte, offset int64) string {
	t.Helper()
	committed := filepath.Join(directory, "spool")
	found := spoolEntries(t, files[committed], offset)
	if len(found) != 1 {
		t.Fatalf("the committed spool file holds %d entries at offset %d, want one", len(found), offset)
	}
	for path, data := range files {
		for _, staged := range spoolEntries(t, data, offset) {
			if path != committed && staged != found[0] {
				t.Fatalf("spool file %s holds %q at offset %d, the committed spool %q", path, staged, offset, found[0])
			}
		}
	}
	return found[0]
}

// spoolEntries returns the texts of the entries at offset in one spool file, failing when the file holds the offset
// more than once.
func spoolEntries(t *testing.T, data []byte, offset int64) []string {
	t.Helper()
	var found []string
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		if start := bytes.Index(line, []byte(`{"offset":`)); start > 0 {
			line = line[start:]
		}
		var entry struct {
			Offset *int64  `json:"offset"`
			Text   *string `json:"safeText"`
		}
		if json.Unmarshal(line, &entry) == nil && entry.Offset != nil && entry.Text != nil && *entry.Offset == offset {
			found = append(found, *entry.Text)
		}
	}
	if len(found) > 1 {
		t.Fatalf("one spool file holds %d entries at offset %d, want at most one", len(found), offset)
	}
	return found
}

func absentFromDirectory(t *testing.T, directory, canary string) {
	t.Helper()
	for path, data := range spoolFiles(t, directory) {
		if bytes.Contains(data, []byte(canary)) {
			t.Fatalf("spool file %s carries the canary", path)
		}
	}
}

// edgeState digests the edge's Traefik configuration directory.
func edgeState(t *testing.T, directory string) [32]byte {
	t.Helper()
	digest := sha256.New()
	check(t, filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(digest, "%s %s\n", path, entry.Type())
		if entry.Type().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			digest.Write(data)
		}
		return nil
	}))
	return [32]byte(digest.Sum(nil))
}

func errorsJoin(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// localSpoolAck reads the agent's reply to one local log request to EOF: "ok\n" and an orderly close. The agent
// consumes the whole request line before it replies, so the collector sees no reset after the acknowledgement and has
// no reason to send the line again (log_sources.go acceptLocalLogs).
func localSpoolAck(t *testing.T, conn net.Conn) {
	t.Helper()
	ack, err := io.ReadAll(io.LimitReader(conn, 4))
	check(t, errorsJoin(err, conn.Close()))
	if string(ack) != "ok\n" {
		t.Fatalf("local spool acknowledgement %q", ack)
	}
}
