//go:build integration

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
	"github.com/codename-dev/codename/internal/transport/egress"
)

// TestLocalLogInputConsumesTheRequestLine sends requests whose JSON value ends on and next to the read boundaries of
// the JSON decoder (64-byte steps in Go 1.27). The collector reads the reply to EOF and sends the line again on an
// error, as a collector does after a reset; every request must end in "ok\n" and EOF, and the spool must hold every
// line exactly once.
func TestLocalLogInputConsumesTheRequestLine(t *testing.T) {
	path, queue := openLogInput(t, "1")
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
		for attempt := 1; attempt <= 2; attempt++ {
			reply, err := collect(path, append(line, '\n'), false)
			if err == nil && reply == "ok\n" {
				break
			}
			t.Errorf("request of %d bytes, attempt %d: reply %q, %v", size, attempt, reply, err)
		}
	}
	spooled := spooledTexts(t, queue)
	for _, text := range sent {
		if spooled[text] != 1 {
			t.Errorf("line of %d bytes spooled %d times, want once", len(text), spooled[text])
		}
	}
	if total := sum(spooled); total != len(sent) {
		t.Errorf("spool holds %d entries for %d requests", total, len(sent))
	}
}

// framingCase is a request that breaks the local log framing and its control, which differs only in the broken
// property.
type framingCase struct {
	name             string
	control, refused []byte
	// spooled is the text the control spools; the 64 KiB control's text is spooled as the spool truncates it.
	spooled    string
	closeWrite bool
}

// TestLocalLogInputRefusesFraming sends requests that break the framing next to controls that differ only in the broken
// property: a request without its line end, with the connection held open or closed for writing after it (the control
// ends it), bytes after the line end in the same write (the control sends the same bytes as a request of their own), a
// line one byte over 64 KiB (the control is exactly 64 KiB with its line end) and two arrays on one line (the control
// is one). A refused request gets no reply and leaves the spool as it was; every control is acknowledged and spooled
// once.
func TestLocalLogInputRefusesFraming(t *testing.T) {
	path, queue := openLogInput(t, "4")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	line := func(text string) []byte { return marshal(t, []spool.Input{{At: at, Text: text}}) }
	sized := func(text string, size int) []byte {
		request := line(text + strings.Repeat("a", size-len(line(text))))
		if len(request) != size {
			t.Fatalf("request of %d bytes, want %d", len(request), size)
		}
		return request
	}
	const limit = 64 << 10
	ended := func(request []byte) []byte { return append(request, '\n') }
	cases := []framingCase{
		{"line end", ended(line("framing line end")), line("framing no line end"), "framing line end", false},
		{"line end before close", ended(line("framing closed line end")), line("framing closed without line end"),
			"framing closed line end", true},
		{"bytes after the line end", ended(line("framing trailing")),
			append(ended(line("framing with trailing")), line("framing trailing")...), "framing trailing", false},
		{"64 KiB", ended(sized("framing limit ", limit-1)), ended(sized("framing over ", limit)), "", false},
		{"one array per line", ended(line("framing one array")),
			ended(append(line("framing first array"), line("framing second array")...)), "framing one array", false},
	}
	want := map[string]int{}
	for _, tc := range cases {
		tc.send(t, path)
		if tc.spooled != "" {
			want[tc.spooled]++
		}
	}
	spooled := spooledTexts(t, queue)
	if total := sum(spooled); total != len(cases) {
		t.Errorf("spool holds %d entries for %d controls", total, len(cases))
	}
	for text, count := range spooled {
		if !strings.HasPrefix(text, "framing limit ") && count != want[text] {
			t.Errorf("spool holds %q %d times, want %d", text, count, want[text])
		}
	}
	for text := range want {
		if spooled[text] == 0 {
			t.Errorf("control %q was not spooled", text)
		}
	}
}

// send sends the refused request, which must get no reply, and then the control, which must get "ok\n" and EOF.
func (tc framingCase) send(t *testing.T, path string) {
	t.Helper()
	if reply, err := collect(path, tc.refused, tc.closeWrite); reply != "" {
		t.Errorf("%s: a refused request got the reply %q (%v), want none", tc.name, reply, err)
	}
	if reply, err := collect(path, tc.control, tc.closeWrite); err != nil || reply != "ok\n" {
		t.Errorf("%s: the control got the reply %q (%v), want \"ok\\n\" and EOF", tc.name, reply, err)
	}
}

// openLogInput starts the local log input over a spool of its own.
func openLogInput(t *testing.T, digit string) (string, *spool.Spool) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "logs")
	scope := spool.Scope{Application: testID(t, digit), Service: testID(t, "2"), Kind: spool.Runtime}
	queue, err := spool.OpenEpoch(directory, scope, spool.MinBytes*16, redact.Redactor{}, testID(t, "3"))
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
	return path, queue
}

// spooledTexts counts the texts the spool holds.
func spooledTexts(t *testing.T, queue *spool.Spool) map[string]int {
	t.Helper()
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
	return spooled
}

func sum(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

// collect is a collector: it connects through the integration fixture dialer (local sockets are opened only at the
// registered transport boundaries), sends one request, optionally closes its side for writing so that the agent reads EOF
// after the request, reads the reply to EOF and reports a read error such as a reset.
func collect(path string, request []byte, closeWrite bool) (string, error) {
	conn, err := egress.DialFixtureUnix(context.Background(), path)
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
	if closeWrite {
		if err := conn.(*net.UnixConn).CloseWrite(); err != nil {
			return "", err
		}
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
