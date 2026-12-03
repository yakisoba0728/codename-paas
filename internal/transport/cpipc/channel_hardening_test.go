package cpipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
)

func TestProcedureRejectsAmbiguousPayloadBeforeHandler(t *testing.T) {
	type fixture struct{ Name string }
	var calls int
	handle := procedure(func(_ context.Context, input fixture) (fixture, error) {
		calls++
		return input, nil
	})
	for _, payload := range []string{
		`{"Name":"fixture","Unexpected":true}`,
		`{"Name":"fixture"} {"Name":"other"}`,
		`{"Name":42}`,
	} {
		if response, err := handle(t.Context(), json.RawMessage(payload)); response != nil || !errors.Is(err, ErrDenied) {
			t.Errorf("procedure returned %s, %v for %q", response, err, payload)
		}
	}
	if calls != 0 {
		t.Fatalf("handler processed %d invalid requests", calls)
	}
	response, err := handle(t.Context(), json.RawMessage(`{"Name":"fixture"}`))
	if err != nil || calls != 1 || string(response) != `{"Name":"fixture"}` {
		t.Fatalf("valid request returned %s, %v, handler calls %d", response, err, calls)
	}
}

func TestFrameWriteDetectsShortWrite(t *testing.T) {
	request := request{Method: "fixture", Body: json.RawMessage(`{}`)}
	if err := writeFrame(shortFrameWriter{}, request); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short frame write = %v, want %v", err, io.ErrShortWrite)
	}
	var frame bytes.Buffer
	if err := writeFrame(&frame, request); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame[struct {
		Method string
		Body   json.RawMessage
	}](&frame)
	if err != nil || got.Method != request.Method || !bytes.Equal(got.Body, request.Body) || frame.Len() != 0 {
		t.Fatalf("frame did not round trip: %+v, %v", got, err)
	}
}

type shortFrameWriter struct{}

func (shortFrameWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }
