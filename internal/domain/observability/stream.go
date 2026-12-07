package observability

import (
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"math"
	"time"

	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

type Service struct {
	source Source
	policy Authorizer
	clock  clock.Clock
	box    cipher.AEAD
	metric *Metrics
}

func NewService(source Source, policy Authorizer, timeSource clock.Clock, cursorKey [32]byte, metrics *Metrics) (*Service, error) {
	if source == nil || policy == nil || timeSource == nil {
		return nil, ErrInvalidRequest
	}
	box, err := newCursorCipher(cursorKey)
	if err != nil {
		return nil, err
	}
	return &Service{source: source, policy: policy, clock: timeSource, box: box, metric: metrics}, nil
}

type Stream struct {
	service *Service
	request Request
	filter  Filter
	binding []byte
	start   cursorState
	head    uint64
	opened  time.Time
}

// Open checks policy and retention before the transport commits its response.
func (s *Service) Open(ctx context.Context, request Request) (*Stream, error) {
	if !request.valid() {
		return nil, ErrInvalidRequest
	}
	opened := s.clock.Now()
	ctx, cancel := context.WithTimeout(ctx, Heartbeat)
	defer cancel()
	if err := request.authorize(ctx, s.policy); err != nil {
		return nil, accessError(err)
	}
	now := opened.UTC()
	binding, err := cursorBinding(request)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	state := cursorState{anchor: now, expires: now.Add(maxWindow)}
	if request.Cursor != "" {
		state, err = decodeCursor(s.box, binding, request.Cursor)
		if err != nil || state.anchor.After(now) {
			return nil, ErrInvalidCursor
		}
	}
	filter, err := request.filter(state.anchor)
	if err != nil {
		return nil, err
	}
	bounds, err := s.bounds(ctx, filter)
	if err != nil {
		return nil, err
	}
	state, err = s.resolveStart(request.Cursor != "", binding, state, bounds, now)
	if err != nil {
		return nil, err
	}
	return &Stream{service: s, request: request, filter: filter, binding: binding, start: state, head: bounds.Head, opened: opened}, nil
}

func (s *Service) resolveStart(resume bool, binding []byte, state cursorState, bounds Bounds, now time.Time) (cursorState, error) {
	if !resume {
		state.position = bounds.Floor
		return state, nil
	}
	if now.Before(state.expires) && state.position >= bounds.Floor && state.position <= bounds.Head {
		return state, nil
	}
	state.position = bounds.Floor
	state.expires = now.Add(maxWindow)
	return cursorState{}, &ExpiredCursor{FirstAvailable: encodeCursor(s.box, binding, state)}
}

func (s *Service) bounds(ctx context.Context, filter Filter) (Bounds, error) {
	bounds, err := s.source.Bounds(ctx, filter)
	if err != nil || bounds.Head < bounds.Floor {
		return Bounds{}, ErrSource
	}
	return bounds, nil
}

// LineSink writes and flushes one complete LF-terminated record. The transport
// must bound blocked writes with ctx's deadline and stop on a partial write.
type LineSink func(ctx context.Context, line []byte) error

// WriteNDJSON pulls one record per successful write, without a producer queue.
func (s *Stream) WriteNDJSON(ctx context.Context, sink LineSink) error {
	if sink == nil {
		return ErrInvalidRequest
	}
	remaining := MaxDuration - s.service.clock.Now().Sub(s.opened)
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	// Reserve time to flush a final record before the transport deadline.
	readCtx, stopRead := context.WithTimeout(ctx, remaining-250*time.Millisecond)
	defer stopRead()
	limit := s.request.Limit
	if limit == 0 {
		limit = 100
	}
	run := s.newRun()
	for ctx.Err() == nil {
		line, reason := run.next(readCtx, limit)
		if ctx.Err() != nil {
			break
		}
		if errors.Is(readCtx.Err(), context.DeadlineExceeded) {
			reason = "deadline"
		}
		if line.Kind == "" && reason == "" {
			continue
		}
		if reason != "" {
			line = record{Kind: "end", At: s.service.clock.Now().UTC(), Cursor: run.lastCursor, Reason: reason}
		}
		if err := s.write(ctx, sink, line); err != nil || reason != "" {
			return err
		}
		run.wrote(line, s.service.clock.Now())
	}
	return ctx.Err()
}

// newRun starts reading at the request cursor. A follow stream has no upper
// bound; otherwise it stops at the head seen when the stream opened.
func (s *Stream) newRun() streamRun {
	run := streamRun{stream: s, cursor: s.start, through: s.head, heartbeatAt: s.opened.Add(Heartbeat)}
	if s.request.Follow {
		run.through = math.MaxUint64
	}
	return run
}

func (s *Stream) write(ctx context.Context, sink LineSink, line record) error {
	data, err := line.line()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Heartbeat)
	defer cancel()
	if err := sink(ctx, data); err != nil {
		return err
	}
	if s.service.metric != nil {
		s.service.metric.record(line)
	}
	return nil
}

type streamRun struct {
	stream      *Stream
	cursor      cursorState
	through     uint64
	lastCursor  string
	heartbeatAt time.Time
	written     int
	data        int
}

// wrote counts a written line, remembers the last data cursor and schedules
// the next heartbeat from now.
func (r *streamRun) wrote(line record, now time.Time) {
	r.written++
	if line.Kind != "heartbeat" {
		r.data++
		r.lastCursor = line.Cursor
	}
	r.heartbeatAt = now.Add(Heartbeat)
}

func (r *streamRun) next(ctx context.Context, limit int) (record, string) {
	ctx, cancel := context.WithTimeout(ctx, Heartbeat)
	defer cancel()
	s := r.stream
	if s.service.clock.Now().Sub(s.opened) >= MaxDuration {
		return record{}, "deadline"
	}
	if err := s.request.authorize(ctx, s.service.policy); err != nil {
		return record{}, endReason(err)
	}
	if r.data == limit || r.written == MaxRecords-1 {
		return record{}, "limit"
	}
	if r.cursor.position >= r.through {
		return record{}, "complete"
	}
	item, err := s.service.source.Next(ctx, s.filter, r.cursor.position, r.through)
	switch {
	case errors.Is(err, ErrComplete):
		return record{}, "complete"
	case errors.Is(err, io.EOF):
		return r.idle(ctx)
	case errors.Is(err, ErrRetention):
		return r.gap(ctx)
	case err != nil:
		return record{}, "unavailable"
	}
	return r.item(ctx, item)
}

func (r *streamRun) item(ctx context.Context, item Item) (record, string) {
	s := r.stream
	if item.position <= r.cursor.position || item.position > r.through || !matchesFilter(s.filter, item) {
		return record{}, "unavailable"
	}
	permission := ReadLogs
	if item.body.Kind == "progress" {
		permission = ReadOperations
	}
	if err := s.service.policy.Authorize(ctx, s.request.Tenant, s.request.AccessID, permission, item.target); err != nil {
		return record{}, endReason(err)
	}
	line := item.body
	line.At = item.at
	line.Cursor = r.advance(item.position)
	return line, ""
}

func (r *streamRun) idle(ctx context.Context) (record, string) {
	s := r.stream
	now := s.service.clock.Now()
	if !s.request.Follow || !s.filter.Until.IsZero() && !now.Before(s.filter.Until) {
		return record{}, "complete"
	}
	if !now.Before(r.heartbeatAt) {
		return record{Kind: "heartbeat", At: now.UTC()}, ""
	}
	timer := s.service.clock.NewTimer(min(time.Second, r.heartbeatAt.Sub(now)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C():
	}
	return record{}, ""
}

func (r *streamRun) gap(ctx context.Context) (record, string) {
	s := r.stream
	bounds, err := s.service.bounds(ctx, s.filter)
	if err != nil || bounds.Floor <= r.cursor.position {
		return record{}, "unavailable"
	}
	if err := s.request.authorize(ctx, s.service.policy); err != nil {
		return record{}, endReason(err)
	}
	return record{Kind: "gap", Reason: string(RetentionGap), At: s.service.clock.Now().UTC(),
		Cursor: r.advance(bounds.Floor)}, ""
}

func (r *streamRun) advance(position uint64) string {
	r.cursor.position = position
	r.cursor.expires = r.stream.service.clock.Now().Add(maxWindow)
	return encodeCursor(r.stream.service.box, r.stream.binding, r.cursor)
}

func endReason(err error) string {
	if errors.Is(err, errcode.AUTH001) || errors.Is(err, errcode.AUTH002) {
		return "revoked"
	}
	return "unavailable"
}
