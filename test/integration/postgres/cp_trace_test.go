//go:build integration

package postgres_test

import (
	"bytes"
	"io"
	"time"
)

// cpTraceWriter timestamps completed stderr lines on the same clock as the
// HTTP client. Only the optional RSS diagnostic enables this trace.
type cpTraceWriter struct {
	file    io.Writer
	pending []byte
}

func (trace *cpTraceWriter) Write(p []byte) (int, error) {
	at := time.Now().AppendFormat(nil, time.RFC3339Nano)
	size := len(p)
	for len(p) != 0 {
		end := bytes.IndexByte(p, '\n')
		if end < 0 {
			trace.pending = append(trace.pending, p...)
			break
		}
		line := append(append(append([]byte(nil), at...), '\t'), trace.pending...)
		line = append(line, p[:end+1]...)
		if _, err := trace.file.Write(line); err != nil {
			return 0, err
		}
		trace.pending = trace.pending[:0]
		p = p[end+1:]
	}
	return size, nil
}
