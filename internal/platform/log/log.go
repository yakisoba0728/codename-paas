package log

import (
	"context"
	"io"
	"log/slog"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const messageBudget = 512

// Fields confines the logger to the shared diagnostic keys.
type Fields struct {
	RequestID   string
	Component   string
	OperationID string
	TargetID    string
	ErrorCode   errcode.Code
	Phase       string
}

type Logger struct {
	logger   *slog.Logger
	redactor redact.Redactor
}

// New creates a JSON logger with no raw error, body, or native runtime fields.
func New(output io.Writer, level slog.Level, redactor redact.Redactor) *Logger {
	return &Logger{
		logger:   slog.New(slog.NewJSONHandler(output, &slog.HandlerOptions{Level: level})),
		redactor: redactor,
	}
}

// Write records an application event; callers use a fixed message and typed metadata.
func (logger *Logger) Write(ctx context.Context, level slog.Level, message string, fields Fields) {
	attrs := make([]slog.Attr, 0, 6)
	for _, attr := range []slog.Attr{
		slog.String("request_id", fields.RequestID),
		slog.String("operation_id", fields.OperationID),
		slog.String("target_id", fields.TargetID),
	} {
		if validate.UUID(attr.Value.String()) == nil {
			attrs = append(attrs, slog.String(attr.Key, logger.redactor.Text(attr.Value.String(), 36)))
		}
	}
	for _, attr := range []slog.Attr{
		slog.String("component", fields.Component), slog.String("phase", fields.Phase),
	} {
		if attr.Value.String() != "" {
			attrs = append(attrs, slog.String(attr.Key, logger.redactor.Text(attr.Value.String(), 64)))
		}
	}
	if _, ok := errcode.Lookup(fields.ErrorCode); ok {
		attrs = append(attrs, slog.String("error_code", string(fields.ErrorCode)))
	}
	logger.logger.LogAttrs(ctx, level, logger.redactor.Text(message, messageBudget), attrs...)
}
