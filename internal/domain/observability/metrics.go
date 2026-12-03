package observability

import (
	"fmt"
	"io"
	"sync/atomic"
)

var recordKinds = [...]string{"log", "progress", "gap", "heartbeat", "end"}
var endReasons = [...]string{"complete", "limit", "deadline", "revoked", "unavailable"}

// Metrics has a fixed set of series for all subjects and targets.
type Metrics struct {
	records [len(recordKinds)]atomic.Uint64
	ends    [len(endReasons)]atomic.Uint64
}

func (m *Metrics) record(line record) {
	for index, kind := range recordKinds {
		if line.Kind == kind {
			m.records[index].Add(1)
			break
		}
	}
	if line.Kind == "end" {
		for index, reason := range endReasons {
			if line.Reason == reason {
				m.ends[index].Add(1)
				break
			}
		}
	}
}

func (m *Metrics) WritePrometheus(w io.Writer) error {
	if _, err := io.WriteString(w, "# TYPE codename_stream_records_total counter\n"); err != nil {
		return err
	}
	for index, kind := range recordKinds {
		if _, err := fmt.Fprintf(w, "codename_stream_records_total{kind=%q} %d\n", kind, m.records[index].Load()); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "# TYPE codename_stream_ends_total counter\n"); err != nil {
		return err
	}
	for index, reason := range endReasons {
		if _, err := fmt.Fprintf(w, "codename_stream_ends_total{reason=%q} %d\n", reason, m.ends[index].Load()); err != nil {
			return err
		}
	}
	return nil
}
