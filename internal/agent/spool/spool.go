// Package spool maintains a bounded on-disk log queue for an agent.
package spool

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	MinBytes     = 64 * 1024
	MaxBytes     = 64 * 1024 * 1024
	MaxBatch     = 64
	maxTextBytes = 4 * 1024
	maxInput     = 64 * 1024
	maxLine      = 32 * 1024
)

var (
	ErrConfig  = errors.New("invalid spool configuration")
	ErrCursor  = errors.New("invalid spool cursor")
	ErrEntry   = errors.New("invalid spool entry")
	ErrStorage = errors.New("spool storage unavailable")
)

type Kind uint8

const (
	Runtime Kind = 1
	Build   Kind = 2
)

// Scope binds a spool epoch to one log source so a gap has the same scope as its data.
type Scope struct {
	Application work.ID
	Service     work.ID
	Operation   work.ID
	Kind        Kind
}

func (s Scope) valid() bool {
	return s.Application != (work.ID{}) && (s.Kind == Runtime || s.Kind == Build)
}

type Cursor struct {
	Epoch      work.ID
	NextOffset uint64
}

type Input struct {
	At   time.Time
	Text string
}

type Entry struct {
	Offset    uint64    `json:"offset"`
	At        time.Time `json:"at"`
	Text      string    `json:"safeText"`
	Truncated bool      `json:"truncated"`
}

type GapReason string

const (
	Capacity  GapReason = "spool-limit"
	Retention GapReason = "retention"
)

type Gap struct {
	Start  uint64
	End    uint64
	Reason GapReason
}

type Page struct {
	Entries []Entry
	Gap     *Gap
	Next    Cursor
}

type Spool struct {
	mu       sync.Mutex
	root     *os.Root
	dir      *os.File
	redactor redact.Redactor
	capacity int
	scope    Scope
	current  snapshot
	failed   bool
}

func (s *Spool) Scope() Scope { return s.scope }

// Checkpoint returns the last CP acknowledgement persisted locally.
func (s *Spool) Checkpoint() (Cursor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable() {
		return Cursor{}, ErrStorage
	}
	return s.current.cursor(s.current.header.Ack), nil
}

// Append commits a batch of sanitized logs under contiguous offsets.
func (s *Spool) Append(inputs []Input) (Cursor, error) {
	if len(inputs) < 1 || len(inputs) > MaxBatch {
		return Cursor{}, ErrEntry
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable() {
		return Cursor{}, ErrStorage
	}
	next := s.current
	if next.header.Next > math.MaxInt64-uint64(len(inputs)) {
		return Cursor{}, ErrEntry
	}
	batch := make([][]byte, 0, len(inputs))
	for _, input := range inputs {
		line, err := s.encode(next.header.Next, input)
		if err != nil {
			return Cursor{}, err
		}
		batch = append(batch, line)
		next.bytes += len(line)
		next.header.Next++
	}
	next.lines = append(next.lines[:len(next.lines):len(next.lines)], batch...)
	for next.bytes > s.capacity {
		next.trimOne()
	}
	if err := s.commit(next); err != nil {
		return Cursor{}, err
	}
	return next.cursor(next.header.Next), nil
}

func (s *Spool) encode(offset uint64, input Input) ([]byte, error) {
	at := input.At.UTC()
	if at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
		return nil, ErrEntry
	}
	entry := Entry{Offset: offset, At: at, Truncated: true}
	if len(input.Text) <= maxInput && utf8.ValidString(input.Text) {
		safe := s.redactor.Text(input.Text, maxInput)
		entry.Text = s.redactor.Text(safe, maxTextBytes)
		entry.Truncated = len(safe) > len(entry.Text) && entry.Text != redact.Mask
	}
	line, err := json.Marshal(entry)
	if err != nil || len(line) >= maxLine {
		return nil, ErrEntry
	}
	return append(line, '\n'), nil
}

// Read replays from a CP cursor, returning a gap before any later entries.
func (s *Spool) Read(from Cursor, limit int) (Page, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable() {
		return Page{}, ErrStorage
	}
	h := s.current.header
	if limit < 1 || limit > MaxBatch || !h.accepts(from) {
		return Page{}, ErrCursor
	}
	if from.NextOffset < h.Floor {
		end, reason := h.Floor, Capacity
		if from.NextOffset < h.Ack {
			end, reason = h.Ack, Retention
		}
		return Page{Gap: &Gap{Start: from.NextOffset, End: end, Reason: reason}, Next: s.current.cursor(end)}, nil
	}
	end := min(h.Next, from.NextOffset+uint64(limit))
	page := Page{Entries: make([]Entry, 0, end-from.NextOffset), Next: s.current.cursor(end)}
	for _, line := range s.current.lines[from.NextOffset-h.Floor : end-h.Floor] {
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			return Page{}, ErrStorage
		}
		page.Entries = append(page.Entries, entry)
	}
	return page, nil
}

// Ack persists a validated CP commit cursor. Duplicate and reordered ACKs are harmless.
func (s *Spool) Ack(committed Cursor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usable() {
		return ErrStorage
	}
	next := s.current
	if !next.header.accepts(committed) {
		return ErrCursor
	}
	if committed.NextOffset <= next.header.Ack {
		return nil
	}
	next.header.Ack = committed.NextOffset
	for next.header.Floor < next.header.Ack {
		next.trimOne()
	}
	return s.commit(next)
}

func (s *Spool) usable() bool { return s.root != nil && !s.failed }

func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return nil
	}
	err := errors.Join(s.root.Close(), s.dir.Close())
	s.root = nil
	return err
}
