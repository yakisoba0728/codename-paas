package observability_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	obs "github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestFollowHeartbeatRetainedGapAndRevocation(t *testing.T) {
	req := request(t)
	req.Follow = true
	first := logItem(t, 1, req.Target, "one")
	fourth := logItem(t, 4, req.Target, "four")
	src := &history{bounds: obs.Bounds{Head: 1}}
	revoked := false
	svc, clock, _ := service(t, src, func(context.Context, model.TenantScope, work.ID, obs.Permission, obs.Target) error {
		if revoked {
			return errcode.AUTH001
		}
		return nil
	})
	src.next = func(_ context.Context, _ obs.Filter, after, _ uint64) (obs.Item, error) {
		switch after {
		case 0:
			return first, nil
		case 1:
			if src.bounds.Floor > 1 {
				return obs.Item{}, obs.ErrRetention
			}
			clock.Advance(obs.Heartbeat)
			return obs.Item{}, io.EOF
		case 3:
			return fourth, nil
		default:
			t.Fatalf("unexpected pull at position %d", after)
			return obs.Item{}, io.EOF
		}
	}
	stream, err := svc.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	var out []map[string]any
	err = stream.WriteNDJSON(t.Context(), func(_ context.Context, line []byte) error {
		item := decode(t, line)
		out = append(out, item)
		kind := item["kind"].(string)
		kinds = append(kinds, kind)
		if kind == "heartbeat" {
			if item["cursor"] != nil {
				t.Fatal("heartbeat advanced cursor")
			}
			src.bounds = obs.Bounds{Floor: 3, Head: 4}
		}
		if kind == "log" && len(out) > 1 {
			revoked = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kinds, []string{"log", "heartbeat", "gap", "log", "end"}) ||
		out[2]["reason"] != "retention" || cursor(t, out[2]) == cursor(t, out[0]) ||
		out[4]["cursor"] != cursor(t, out[3]) {
		t.Fatalf("follow = %+v", out)
	}
	assertEnd(t, out[4], "revoked")
}

func TestStreamBoundsAndDeadline(t *testing.T) {
	req := request(t)
	req.Limit = obs.MaxRecords
	src := &history{bounds: obs.Bounds{Head: obs.MaxRecords + 1}}
	svc, clock, _ := service(t, src, allow)
	req.From = now.Add(-24*time.Hour - time.Second)
	if _, err := svc.Open(t.Context(), req); !errors.Is(err, obs.ErrInvalidRequest) {
		t.Fatalf("oversized window: %v", err)
	}
	req.From = time.Time{}
	item := logItem(t, 1, req.Target, "first")
	src.next = func(_ context.Context, _ obs.Filter, after, _ uint64) (obs.Item, error) {
		if after == 0 {
			return item, nil
		}
		return (obs.Records{}).Log(after+1, req.Target, item.At(), obs.RuntimeLog, "entry", false)
	}
	out := collect(t, svc, req)
	if len(out) != obs.MaxRecords {
		t.Fatalf("stream exceeded cap or stopped prematurely: %d", len(out))
	}
	assertEnd(t, out[obs.MaxRecords-1], "limit")
	req.Follow = true
	src.next = func(context.Context, obs.Filter, uint64, uint64) (obs.Item, error) {
		clock.Advance(obs.MaxDuration)
		return obs.Item{}, io.EOF
	}
	out = collect(t, svc, req)
	assertEnd(t, out[len(out)-1], "deadline")
}

func TestLifecycleNotificationProjection(t *testing.T) {
	req := request(t)
	operationID := work.ID{15}
	event, err := obs.NewOperationEvent(work.ID{17}, req.Target.Scope, operationID, now, model.OperationFailed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obs.NewOperationEvent(event.ID(), event.Scope(), event.Operation(), event.At(), model.OperationVerify); !errors.Is(err, obs.ErrInvalidRequest) {
		t.Fatalf("progress created a delivery event: %v", err)
	}
	destination := work.ID{18}
	sub := obs.Subscription{Destination: destination, Scope: req.Target.Scope, EventTypes: []obs.EventType{obs.OperationFailed}}
	delivery, ok := obs.NotificationFor(event, sub)
	if !ok || delivery.Destination != destination || delivery.Payload.ID != event.ID() || delivery.Payload.Type != event.Type() {
		t.Fatalf("projected delivery = %+v, %t", delivery, ok)
	}
	data, err := json.Marshal(delivery.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatal(err)
	}
	fields, ok := body["data"].(map[string]any)
	if !ok || len(fields) != 2 || fields["operationRef"] != operationID.String() ||
		bytes.Contains(data, []byte(destination.String())) {
		t.Fatalf("unexpected external payload: %s", data)
	}
	sub.Scope.OrganizationID = work.ID{19}
	if _, ok := obs.NotificationFor(event, sub); ok {
		t.Fatal("projected delivery to a different organization")
	}
	sub.Scope = req.Target.Scope
	sub.EventTypes = []obs.EventType{obs.OperationSucceeded}
	if _, ok := obs.NotificationFor(event, sub); ok {
		t.Fatal("projected unsubscribed event")
	}
}
