package bootstrap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
)

type sessionLogSource struct {
	Epoch       work.ID `json:"epoch"`
	Application work.ID `json:"application"`
	Service     work.ID `json:"service,omitempty"`
	Operation   work.ID `json:"operation,omitempty"`
	Kind        string  `json:"kind"`
	Directory   string  `json:"directory"`
	MaxBytes    int     `json:"maxBytes"`
	LocalSocket string  `json:"localSocket,omitempty"`
}

type sessionLogs struct {
	replays map[work.ID]LogReplay
	inputs  []*localLogInput
}

func openSessionLogs(ctx context.Context, client LogClient, sources []sessionLogSource) (sessionLogs, error) {
	if len(sources) > 16 {
		return sessionLogs{}, spool.ErrConfig
	}
	logs := sessionLogs{replays: make(map[work.ID]LogReplay, len(sources))}
	for _, source := range sources {
		kind := spool.Runtime
		switch source.Kind {
		case "runtime":
		case "build":
			kind = spool.Build
			if source.Operation == (work.ID{}) {
				logs.close()
				return sessionLogs{}, spool.ErrConfig
			}
		default:
			logs.close()
			return sessionLogs{}, spool.ErrConfig
		}
		if _, exists := logs.replays[source.Epoch]; exists {
			logs.close()
			return sessionLogs{}, spool.ErrConfig
		}
		scope := spool.Scope{Application: source.Application, Service: source.Service, Operation: source.Operation, Kind: kind}
		queue, err := spool.OpenEpoch(source.Directory, scope, source.MaxBytes, redact.Redactor{}, source.Epoch)
		if err != nil {
			logs.close()
			return sessionLogs{}, err
		}
		logs.replays[source.Epoch] = LogReplay{Client: client, Source: queue}
		if source.LocalSocket != "" {
			input, err := startLocalLogInput(ctx, source.LocalSocket, source.Directory, queue)
			if err != nil {
				logs.close()
				return sessionLogs{}, err
			}
			logs.inputs = append(logs.inputs, input)
		}
	}
	return logs, nil
}

func (l sessionLogs) replay(ctx context.Context, grant *agentwire.DataStreamGrant, expires time.Time,
	sign func(context.Context, agentwire.Message) error) error {
	if grant == nil || grant.Cursor == nil {
		return agentwire.ErrFrame
	}
	epoch, err := work.ParseID(grant.Cursor.SpoolEpoch)
	if err != nil {
		return err
	}
	return l.replays[epoch].ReplayGrant(ctx, grant, expires, sign)
}

func (l sessionLogs) close() {
	for _, input := range l.inputs {
		_ = input.listener.Close()
		<-input.done
	}
	for _, replay := range l.replays {
		_ = replay.Source.Close()
	}
}

// A workload log collector connected to this private socket receives an ACK only after spooling.
type localLogInput struct {
	listener *net.UnixListener
	done     chan struct{}
}

func startLocalLogInput(ctx context.Context, path, directory string, queue *spool.Spool) (*localLogInput, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != directory {
		return nil, spool.ErrConfig
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket != 0 {
		// The spool owns its directory lock before replacing a crashed agent's socket.
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, spool.ErrConfig
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	input := &localLogInput{listener: listener, done: make(chan struct{})}
	go func() {
		defer close(input.done)
		stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
		defer stop()
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			acceptLocalLogs(conn, queue)
		}
	}()
	return input, nil
}

func acceptLocalLogs(conn *net.UnixConn, queue *spool.Spool) {
	defer func() { _ = conn.Close() }()
	if conn.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	// A JSON line ends the request. The whole line is read before the reply, so that closing never leaves request
	// bytes unread: a socket closed with unread input resets the collector's read after the acknowledgement, and a
	// collector that retries on that error spools the line twice. Limiting the reader caps work before redaction.
	const limit = 64 << 10
	lines := bufio.NewReader(io.LimitReader(conn, limit))
	line, err := lines.ReadBytes('\n')
	if err != nil || lines.Buffered() != 0 {
		return
	}
	reader := json.NewDecoder(bytes.NewReader(line))
	reader.DisallowUnknownFields()
	var entries []spool.Input
	if reader.Decode(&entries) != nil || reader.More() || len(entries) == 0 || len(entries) > spool.MaxBatch {
		return
	}
	if _, err := queue.Append(entries); err == nil {
		_, _ = io.WriteString(conn, "ok\n")
	}
}
