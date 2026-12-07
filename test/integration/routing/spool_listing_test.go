//go:build integration

package routing_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

// RC 47718884211 postgres-routing: the CP's ACK of a cell's control line made the agent commit its spool while the
// test listed the directory for the credential line, so the listing held the stage file spool.tmp with the same entry
// next to the committed spool, and the entry was counted twice. The entry is read from the committed spool; the
// staged copy must agree with it.
func TestSpoolEntryReadsTheCommittedSpoolDuringACommit(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	queue, err := spool.Open(directory, spool.Scope{Application: work.ID{1}, Service: work.ID{2}, Kind: spool.Runtime},
		spool.MinBytes, redact.Redactor{})
	check(t, err)
	t.Cleanup(func() { check(t, queue.Close()) })
	_, err = queue.Append([]spool.Input{{At: time.Now(), Text: "backup upload completed"}})
	check(t, err)
	root, err := os.OpenRoot(directory)
	check(t, err)
	defer func() { check(t, root.Close()) }()
	committed, err := root.ReadFile("spool")
	check(t, err)
	// The agent's next commit has staged its snapshot and not yet renamed it over spool.
	check(t, root.WriteFile("spool.tmp", committed, 0o600))
	if entry := spoolEntry(t, directory, spoolFiles(t, directory), 0); entry != "backup upload completed" {
		t.Fatalf("the entry at offset 0 is %q", entry)
	}
}
