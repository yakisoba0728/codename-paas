package bootstrap

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/agent/spool"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/workcodec"
)

type logSpoolConfig struct {
	Directory string
	Scope     spool.Scope
	MaxBytes  int
}

func (c *logSpoolConfig) open() (*spool.Spool, error) {
	if c == nil {
		return nil, nil
	}
	return spool.Open(c.Directory, c.Scope, c.MaxBytes, redact.New())
}

type LogClient interface {
	OpenData(context.Context) agentwire.Stream
}

// LogReplay is configured with a source's private spool and the operations
// session's frame signer. The caller supplies the short-lived CP grant.
type LogReplay struct {
	Client LogClient
	Source *spool.Spool
	Sign   func(context.Context, agentwire.Message) error
}

func (r LogReplay) Send(ctx context.Context, hello *agentwire.DataStreamHello, expires time.Time) error {
	if r.Client == nil || r.Source == nil || r.Sign == nil || hello == nil || hello.Cursor == nil ||
		hello.SessionId == "" || len(hello.Grant) == 0 || !expires.After(time.Now()) {
		return agentwire.ErrFrame
	}
	epoch, err := work.ParseID(hello.Cursor.SpoolEpoch)
	if err != nil {
		return agentwire.ErrFrame
	}
	cursor := spool.Cursor{Epoch: epoch, NextOffset: hello.Cursor.NextOffset}
	ctx, cancel := context.WithDeadline(ctx, expires)
	stream := r.Client.OpenData(ctx)
	defer func() {
		cancel()
		_ = stream.CloseRequest()
		_ = stream.CloseResponse()
	}()

	if err := stream.Send(hello); err != nil {
		return err
	}
	for range agentwire.MaxLogGrantFrames {
		page, err := r.Source.Read(cursor, spool.MaxBatch/2)
		if err != nil || page.Next == cursor {
			return err
		}
		if err := r.sendPage(ctx, stream, cursor, page); err != nil {
			return err
		}
		cursor = page.Next
	}
	return nil
}

func (r LogReplay) sendPage(ctx context.Context, stream agentwire.Stream, from spool.Cursor, page spool.Page) error {
	message := spoolMessage(r.Source.Scope(), from, page)
	if err := r.Sign(ctx, message); err != nil {
		return err
	}
	if err := stream.Send(message); err != nil {
		return err
	}
	response, err := stream.Receive()
	if err != nil {
		return err
	}
	ack, ok := response.(*agentwire.LogAck)
	if !ok || ack.Cursor == nil || ack.Cursor.SpoolEpoch != page.Next.Epoch.String() || ack.Cursor.NextOffset != page.Next.NextOffset {
		return agentwire.ErrFrame
	}
	return r.Source.Ack(page.Next)
}

func spoolMessage(scope spool.Scope, from spool.Cursor, page spool.Page) agentwire.Message {
	if page.Gap != nil {
		reason := agentwire.LogCapacity
		if page.Gap.Reason == spool.Retention {
			reason = agentwire.LogRetention
		}
		return &agentwire.LogGap{SpoolEpoch: from.Epoch.String(), StartOffset: page.Gap.Start, EndOffset: page.Gap.End, Reason: reason}
	}
	kind := agentwire.LogRuntime
	if scope.Kind == spool.Build {
		kind = agentwire.LogBuild
	}
	entries := make([]*agentwire.LogEntry, 0, len(page.Entries))
	for _, entry := range page.Entries {
		item := &agentwire.LogEntry{Offset: entry.Offset, ObservedAt: workcodec.Timestamp(entry.At),
			ApplicationId: scope.Application.String(), Kind: kind, SafeText: entry.Text, Truncated: entry.Truncated}
		if scope.Service != (work.ID{}) {
			item.ServiceId = scope.Service.String()
		}
		if scope.Operation != (work.ID{}) {
			item.OperationId = scope.Operation.String()
		}
		entries = append(entries, item)
	}
	return &agentwire.LogBatch{Cursor: &agentwire.SpoolCursor{SpoolEpoch: from.Epoch.String(), NextOffset: from.NextOffset}, Entries: entries}
}

// ReplayGrant can be passed to an operations session as its log replay handler.
func (r LogReplay) ReplayGrant(ctx context.Context, grant *agentwire.DataStreamGrant, expires time.Time,
	sign func(context.Context, agentwire.Message) error,
) error {
	if r.Source == nil {
		return agentwire.ErrFrame
	}
	scope := r.Source.Scope()
	var operation string
	if scope.Operation != (work.ID{}) {
		operation = scope.Operation.String()
	}
	if grant == nil || grant.Cursor == nil || grant.ApplicationId != scope.Application.String() || grant.OperationId != operation {
		return agentwire.ErrFrame
	}
	epoch, err := work.ParseID(grant.Cursor.GetSpoolEpoch())
	if err != nil {
		return err
	}
	if err := r.Source.Ack(spool.Cursor{Epoch: epoch, NextOffset: grant.Cursor.NextOffset}); err != nil {
		return err
	}
	r.Sign = sign
	body, err := agentwire.Encode(grant)
	if err != nil {
		return err
	}
	return r.Send(ctx, &agentwire.DataStreamHello{Grant: body, SessionId: grant.SessionId, Cursor: grant.Cursor}, expires)
}
