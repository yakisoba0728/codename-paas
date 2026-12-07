//go:build integration

package routing_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// spoolFileHeader mirrors the binary header the agent writes at the start of its spool file (internal/agent/spool
// snapshot.go header, big-endian). The routing lab may not depend on the agent's spool package, so the test writes the
// file format itself.
type spoolFileHeader struct {
	Format                          [8]byte
	Application, Service, Operation [16]byte
	Kind                            uint8
	Epoch                           [16]byte
	Ack, Floor, Next                uint64
}

// spoolFile returns a spool file holding one entry per text from offset 0, as the agent writes it: the header
// followed by one JSON entry per line.
func spoolFile(t *testing.T, texts ...string) []byte {
	t.Helper()
	var file bytes.Buffer
	header := spoolFileHeader{Format: [8]byte([]byte("CNSPOOL1")), Application: [16]byte{1}, Service: [16]byte{2}, Kind: 1,
		Epoch: [16]byte{3}, Next: uint64(len(texts))}
	check(t, binary.Write(&file, binary.BigEndian, header))
	for offset, text := range texts {
		line, err := json.Marshal(struct {
			Offset    uint64    `json:"offset"`
			At        time.Time `json:"at"`
			Text      string    `json:"safeText"`
			Truncated bool      `json:"truncated"`
		}{Offset: uint64(offset), At: time.Now().UTC(), Text: text})
		check(t, err)
		file.Write(append(line, '\n'))
	}
	return file.Bytes()
}

// RC 47718884211 postgres-routing: the CP's ACK of a cell's control line made the agent commit its spool while the
// test listed the directory for the credential line, so the listing held the stage file spool.tmp with the same entry
// next to the committed spool, and the entry was counted twice. The entry is read from the committed spool; the
// staged copy must agree with it.
func TestSpoolEntryReadsTheCommittedSpoolDuringACommit(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	check(t, os.Mkdir(directory, 0o700))
	root, err := os.OpenRoot(directory)
	check(t, err)
	defer func() { check(t, root.Close()) }()
	committed := spoolFile(t, "backup upload completed")
	check(t, root.WriteFile("spool", committed, 0o600))
	// The agent's next commit has staged its snapshot and not yet renamed it over spool.
	check(t, root.WriteFile("spool.tmp", committed, 0o600))
	if entry := spoolEntry(t, directory, spoolFiles(t, directory), 0); entry != "backup upload completed" {
		t.Fatalf("the entry at offset 0 is %q", entry)
	}
}
