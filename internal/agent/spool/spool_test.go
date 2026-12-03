package spool

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

var (
	testScope = Scope{Application: work.ID{1}, Service: work.ID{2}, Kind: Runtime}
	testTime  = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
)

func openTest(t *testing.T, path string) *Spool {
	t.Helper()
	queue, err := Open(path, testScope, MinBytes, redact.New("synthetic-canary"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := queue.Close(); err != nil {
			t.Error(err)
		}
	})
	return queue
}

func TestSpoolSnapshotRejectsRelativeLink(t *testing.T) {
	queue := openTest(t, filepath.Join(t.TempDir(), "spool"))
	if err := queue.root.Rename(snapshotFile, "other"); err != nil {
		t.Fatal(err)
	}
	if err := queue.root.Symlink("other", snapshotFile); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.load(); err == nil {
		t.Fatal("spool followed a relative link")
	}
}

func checkpoint(t *testing.T, queue *Spool) Cursor {
	t.Helper()
	pos, err := queue.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	return pos
}

func appendLogs(t *testing.T, queue *Spool, entries ...Input) Cursor {
	t.Helper()
	pos, err := queue.Append(entries)
	if err != nil {
		t.Fatal(err)
	}
	return pos
}

func checkClose(t *testing.T, queue *Spool) {
	t.Helper()
	if err := queue.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRestartACKAndRedaction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	queue := openTest(t, path)
	start := checkpoint(t, queue)
	end := appendLogs(t, queue, Input{At: testTime, Text: "Authorization: Basic synthetic-canary"},
		Input{At: testTime, Text: "\x1b[31mreadable\x1b[0m"}, Input{At: testTime, Text: strings.Repeat("x", maxInput+1)})
	page, err := queue.Read(start, 2)
	if err != nil || end.NextOffset != 3 || len(page.Entries) != 2 || page.Next.NextOffset != 2 {
		t.Fatalf("page = %+v, end = %+v, error = %v", page, end, err)
	}
	if page.Entries[0].Text != redact.Mask || page.Entries[1].Text != "readable" {
		t.Fatalf("spool records = %+v", page.Entries)
	}
	data, err := queue.root.ReadFile(snapshotFile)
	if err != nil || bytes.Contains(data, []byte("synthetic-canary")) {
		t.Fatal("spool file contains raw log text or could not be read")
	}
	if err := queue.Ack(page.Next); err != nil {
		t.Fatal(err)
	}
	if err := queue.Ack(start); err != nil {
		t.Fatal(err)
	}
	checkClose(t, queue)
	queue = openTest(t, path)
	if got := checkpoint(t, queue); got != page.Next {
		t.Fatalf("checkpoint = %v, want %v", got, page.Next)
	}
	replay, err := queue.Read(page.Next, MaxBatch)
	if err != nil || replay.Next != end || len(replay.Entries) != 1 ||
		replay.Entries[0].Offset != 2 || !replay.Entries[0].Truncated || replay.Entries[0].Text != "" {
		t.Fatalf("replay = %+v, error = %v", replay, err)
	}
	gap, err := queue.Read(start, 1)
	if err != nil || gap.Gap == nil || *gap.Gap != (Gap{Start: 0, End: 2, Reason: Retention}) {
		t.Fatalf("retention page = %+v, error = %v", gap, err)
	}
}

func TestCapacityGapIsDurable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	queue := openTest(t, path)
	first := appendLogs(t, queue, Input{At: testTime, Text: "committed"})
	if err := queue.Ack(first); err != nil {
		t.Fatal(err)
	}
	large := Input{At: testTime, Text: strings.Repeat("<", maxTextBytes)}
	end := appendLogs(t, queue, large, large, large, large)
	info, err := os.Stat(filepath.Join(path, snapshotFile))
	if err != nil || info.Size() > MinBytes/2 {
		t.Fatalf("snapshot budget exceeded or unavailable: %v", err)
	}
	checkClose(t, queue)
	queue = openTest(t, path)
	page, err := queue.Read(first, MaxBatch)
	if err != nil || page.Gap == nil || *page.Gap != (Gap{Start: 1, End: 4, Reason: Capacity}) ||
		page.Next.NextOffset != 4 || len(page.Entries) != 0 {
		t.Fatalf("capacity page = %+v, error = %v", page, err)
	}
	replay, err := queue.Read(page.Next, MaxBatch)
	if err != nil || replay.Next != end || len(replay.Entries) != 1 || replay.Entries[0].Offset != 4 {
		t.Fatalf("replay = %+v, error = %v", replay, err)
	}
}

func TestInvalidInputsAndFailedCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	queue := openTest(t, path)
	start := checkpoint(t, queue)
	if _, err := queue.Append([]Input{{At: testTime}, {}}); !errors.Is(err, ErrEntry) {
		t.Fatalf("invalid batch: %v", err)
	}
	for _, cursor := range []Cursor{{Epoch: start.Epoch, NextOffset: 1}, {Epoch: work.ID{9}}} {
		if _, err := queue.Read(cursor, 1); !errors.Is(err, ErrCursor) {
			t.Fatalf("accepted read cursor %v: %v", cursor, err)
		}
		if err := queue.Ack(cursor); !errors.Is(err, ErrCursor) {
			t.Fatalf("accepted ACK cursor %v: %v", cursor, err)
		}
	}
	if duplicate, err := Open(path, testScope, MinBytes, redact.Redactor{}); !errors.Is(err, ErrStorage) {
		t.Fatalf("duplicate open = %v, %v", duplicate, err)
	}
	stage := filepath.Join(path, stageFile)
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(stage, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	input := Input{At: testTime, Text: "retry"}
	if _, err := queue.Append([]Input{input}); !errors.Is(err, ErrStorage) {
		t.Fatalf("failed stage = %v", err)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if got := appendLogs(t, queue, input); got.NextOffset != 1 {
		t.Fatalf("failed batch consumed offsets: %v", got)
	}
}

func TestIncompleteStageAndCorruptSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	queue := openTest(t, path)
	start := checkpoint(t, queue)
	appendLogs(t, queue, Input{At: testTime, Text: "committed"})
	checkClose(t, queue)
	stage := filepath.Join(path, stageFile)
	if err := os.WriteFile(stage, []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	queue = openTest(t, path)
	if _, err := os.Stat(stage); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stage recovery = %v", err)
	}
	page, err := queue.Read(start, MaxBatch)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Text != "committed" {
		t.Fatalf("committed page = %+v, %v", page, err)
	}
	checkClose(t, queue)
	otherScope := testScope
	otherScope.Application = work.ID{8}
	if changed, err := Open(path, otherScope, MinBytes, redact.Redactor{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("changed scope open = %v, %v", changed, err)
	}
	if err := os.Truncate(filepath.Join(path, snapshotFile), 1); err != nil {
		t.Fatal(err)
	}
	if changed, err := Open(path, testScope, MinBytes, redact.Redactor{}); !errors.Is(err, ErrStorage) {
		t.Fatalf("corrupted open = %v, %v", changed, err)
	}
}
