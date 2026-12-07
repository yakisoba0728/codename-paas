package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

const maxRecord = 32 << 10

type streamResult struct {
	cursor string
	reason client.StreamEndReason
}

func (s *session) consumeStream(response reply, guard protector, cursor string) (streamResult, error) {
	defer func() { _ = response.body.Close() }()
	result := streamResult{cursor: cursor}
	if response.status != 200 {
		return result, readProblem(response, guard)
	}
	if media(response.mime) != ndjsonType {
		return result, issue(errcode.PLATFORM001, "response", "")
	}
	reader := bufio.NewReaderSize(response.body, maxRecord+1)
	for range 1000 {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return result, issue(errcode.PLATFORM001, "response", "")
			}
			return result, issue(errcode.PLATFORM002, "stream", "")
		}
		end, err := s.streamRecord(bytes.TrimSpace(line), &result, guard)
		if err != nil || end {
			return result, err
		}
	}
	return result, issue(errcode.PLATFORM002, "stream", "")
}

func (s *session) streamRecord(line []byte, result *streamResult, guard protector) (bool, error) {
	var record struct {
		Kind   string
		Cursor string
		At     time.Time
	}
	invalid := issue(errcode.PLATFORM001, "response", "")
	if !guard.safe(line) || json.Unmarshal(line, &record) != nil || record.At.IsZero() {
		return false, invalid
	}
	switch record.Kind {
	case "log", "progress", "gap":
		if !validCursor(record.Cursor) {
			return false, invalid
		}
		result.cursor = record.Cursor
	case "heartbeat":
		if record.Cursor != "" {
			return false, invalid
		}
	case "end":
		var end client.StreamEnd
		if json.Unmarshal(line, &end) != nil || !end.Reason.Valid() ||
			(end.Cursor != nil && !validCursor(*end.Cursor)) {
			return false, invalid
		}
		result.reason = end.Reason
		if end.Problem != nil {
			// Public diagnostics are rendered from the registry; remote free text never becomes a CLI diagnostic.
			return true, streamFailure(end.Reason)
		}
	default:
		return false, invalid
	}
	if _, err := s.Stdout.Write(append(bytes.Clone(line), '\n')); err != nil {
		return false, invalid
	}
	s.streamStarted = true
	return record.Kind == "end", streamFailure(result.reason)
}

func streamFailure(reason client.StreamEndReason) error {
	switch reason {
	case client.StreamEndReasonRevoked:
		return issue(errcode.STREAM002, "", "")
	case client.StreamEndReasonUnavailable:
		return issue(errcode.PLATFORM002, "stream", "")
	case client.StreamEndReasonComplete, client.StreamEndReasonDeadline, client.StreamEndReasonLimit:
		return nil
	}
	return nil
}

func (s *session) wait(parent context.Context, cmd *cobra.Command, streamAPI client.ClientInterface, link Connection, input request, guard protector) error {
	streamParams, err := decode[client.StreamOperationParams](input.params)
	if err != nil {
		return err
	}
	ctx, cancel := waitContext(parent, cmd)
	defer cancel()
	link.Accept = jsonType
	api, err := s.NewClient(ctx, link)
	if err != nil || api == nil {
		return issue(errcode.PLATFORM001, "connection", "")
	}
	return s.waitForOperation(ctx, api, streamAPI, input.ids[0], streamParams, guard)
}

type operationFollowUp func(context.Context, client.UID, []byte) error

func (s *session) followAccepted(parent context.Context, cmd *cobra.Command, api client.ClientInterface, link Connection, id client.UID, guard protector, follow operationFollowUp) error {
	ctx, cancel := waitContext(parent, cmd)
	defer cancel()
	link.Accept = ndjsonType
	streamAPI, err := s.NewClient(ctx, link)
	if err != nil || streamAPI == nil {
		return &failure{code: errcode.PLATFORM001, text: "connection", operation: id.String()}
	}
	data, err := s.track(ctx, api, streamAPI, id, client.StreamOperationParams{AcceptLanguage: &s.language}, guard, false)
	if err != nil {
		return err
	}
	if follow != nil {
		if err := follow(parent, id, data); err != nil {
			return operationError(err, id)
		}
	}
	return s.show(data, guard)
}

func waitContext(parent context.Context, cmd *cobra.Command) (context.Context, context.CancelFunc) {
	timeout, _ := cmd.Flags().GetDuration("timeout")
	return context.WithTimeout(parent, timeout)
}

func (s *session) waitForOperation(ctx context.Context, api, streamAPI client.ClientInterface, id client.UID, params client.StreamOperationParams, guard protector) error {
	_, err := s.track(ctx, api, streamAPI, id, params, guard, true)
	return err
}

func (s *session) track(ctx context.Context, api, streamAPI client.ClientInterface, id client.UID, params client.StreamOperationParams, guard protector, emit bool) ([]byte, error) {
	for {
		cursor, err := s.readProgress(ctx, streamAPI, id, params, guard, emit)
		if stop := canceled(ctx, id.String()); stop != nil {
			return nil, stop
		}
		if err != nil && !errors.Is(err, errcode.PLATFORM002) {
			return nil, operationError(err, id)
		}
		data, done, err := s.operationState(ctx, api, id, guard)
		if stop := canceled(ctx, id.String()); stop != nil {
			return nil, stop
		}
		if done || err != nil && !errors.Is(err, errcode.PLATFORM002) {
			return data, err
		}
		if cursor != "" {
			params.Cursor = &cursor
		}
		if !delay(ctx, time.Second) {
			return nil, canceled(ctx, id.String())
		}
	}
}

func (s *session) readProgress(ctx context.Context, api client.ClientInterface, id client.UID, params client.StreamOperationParams, guard protector, emit bool) (string, error) {
	response, err := api.StreamOperation(ctx, id, &params)
	if err != nil {
		return "", executionError(err)
	}
	cursor := ""
	if params.Cursor != nil {
		cursor = *params.Cursor
	}
	sink := *s
	if !emit {
		sink.Stdout = io.Discard
	}
	result, err := sink.consumeStream(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard, cursor)
	if emit {
		s.streamStarted = sink.streamStarted
	}
	return result.cursor, err
}

func (s *session) operationState(ctx context.Context, api client.ClientInterface, id client.UID, guard protector) ([]byte, bool, error) {
	response, err := api.GetOperation(ctx, id, &client.GetOperationParams{AcceptLanguage: &s.language})
	if err != nil {
		return nil, false, operationError(executionError(err), id)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return nil, false, operationError(err, id)
	}
	var operation client.Operation
	if json.Unmarshal(data, &operation) != nil || operation.Status == nil ||
		operation.Metadata.Uid != id || !operation.Status.Phase.Valid() {
		return nil, false, operationError(issue(errcode.PLATFORM001, "response", ""), id)
	}
	switch operation.Status.Phase {
	case client.OperationPhaseSucceeded:
		return data, true, nil
	case client.OperationPhaseFailed:
		remote := &remoteFailure{operation: id.String(), document: data,
			step: operation.Status.Step, failureClass: operation.Status.FailureClass}
		if operation.Status.Problem != nil {
			code := errcode.Code(operation.Status.Problem.Code)
			if _, known := errcode.Lookup(code); known {
				return nil, true, operationError(code, id)
			}
			remote.code = operation.Status.Problem.Code
		}
		return nil, true, remote
	case client.OperationPhasePartiallyApplied, client.OperationPhaseHeld:
		return nil, true, operationError(errcode.WORK002, id)
	case client.OperationPhaseCancelled:
		return nil, true, operationError(errcode.WORK003, id)
	case client.OperationPhaseBuild, client.OperationPhaseCancelling, client.OperationPhaseDrain,
		client.OperationPhasePrepare, client.OperationPhasePublish, client.OperationPhaseQueued,
		client.OperationPhaseResolve, client.OperationPhaseRetryWait, client.OperationPhaseShift, client.OperationPhaseVerify:
		return data, false, nil
	}
	return nil, false, operationError(issue(errcode.PLATFORM001, "response", ""), id)
}

func operationError(err error, id client.UID) *failure {
	var problem *failure
	if errors.As(err, &problem) {
		copy := *problem
		copy.operation = id.String()
		return &copy
	}
	return &failure{code: errcode.Of(err), operation: id.String()}
}

func (f *failure) Is(err error) bool {
	code, ok := err.(errcode.Code)
	return ok && f.code == code
}

func nonzeroID(id client.UID) bool { return id != (client.UID{}) }

func delay(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
