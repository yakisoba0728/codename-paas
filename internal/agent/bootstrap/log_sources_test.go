package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

// TestLocalLogInputConsumesTheRequestLine sends requests whose JSON value ends on and next to the read boundaries of
// the JSON decoder (64-byte steps in Go 1.27). The collector reads the reply to EOF and sends the line again on an
// error, as a collector does after a reset; every request must end in "ok\n" and EOF, and the spool must hold every
// line exactly once.
func TestLocalLogInputConsumesTheRequestLine(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	application, service, epoch := testID(t, "1"), testID(t, "2"), testID(t, "3")
	queue, err := spool.OpenEpoch(directory, spool.Scope{Application: application, Service: service, Kind: spool.Runtime},
		spool.MinBytes*16, redact.Redactor{}, epoch)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	path := filepath.Join(directory, "input.sock")
	input, err := startLocalLogInput(ctx, path, directory, queue)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		<-input.done
		if err := queue.Close(); err != nil {
			t.Error(err)
		}
	})
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	frame := len(marshal(t, []spool.Input{{At: at}}))
	var sent []string
	for _, size := range []int{64, 128, 256, 512, 4096, 127, 129, 4097} {
		prefix := fmt.Sprintf("%d ", size)
		text := prefix + strings.Repeat("a", size-frame-len(prefix))
		line := marshal(t, []spool.Input{{At: at, Text: text}})
		if len(line) != size {
			t.Fatalf("request of %d bytes, want %d", len(line), size)
		}
		sent = append(sent, text)
		for attempt := 1; ; attempt++ {
			reply, err := collect(path, append(line, '\n'))
			if err == nil && reply == "ok\n" {
				break
			}
			t.Errorf("request of %d bytes, attempt %d: reply %q, %v", size, attempt, reply, err)
			if attempt == 2 {
				break
			}
		}
	}
	start, err := queue.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	page, err := queue.Read(start, spool.MaxBatch)
	if err != nil {
		t.Fatal(err)
	}
	spooled := map[string]int{}
	for _, entry := range page.Entries {
		spooled[entry.Text]++
	}
	for _, text := range sent {
		if spooled[text] != 1 {
			t.Errorf("line of %d bytes spooled %d times, want once", len(text), spooled[text])
		}
	}
	if len(page.Entries) != len(sent) {
		t.Errorf("spool holds %d entries for %d requests", len(page.Entries), len(sent))
	}
}

// collect is a collector: it sends one request, reads the reply to EOF and reports a read error such as a reset.
func collect(path string, request []byte) (string, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("unix", path)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	if _, err := conn.Write(request); err != nil {
		return "", err
	}
	reply, err := io.ReadAll(conn)
	return string(reply), err
}

func testID(t *testing.T, digit string) work.ID {
	t.Helper()
	id, err := work.ParseID(strings.Repeat(digit, 8) + "-" + strings.Repeat(digit, 4) + "-4" + strings.Repeat(digit, 3) + "-8" +
		strings.Repeat(digit, 3) + "-" + strings.Repeat(digit, 12))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
