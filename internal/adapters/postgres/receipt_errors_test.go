package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestReceiptSQLFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		reject      bool
		retry       bool
	}{
		{name: "check violation", state: "23514", reject: true},
		{name: "invalid value", state: "22P02", reject: true},
		{name: "value too long", state: "22001", reject: true},
		{name: "serialization conflict", state: "40001", retry: true},
		{name: "deadlock", state: "40P01", retry: true},
		{name: "lock unavailable", state: "55P03", retry: true},
		{name: "permission lost", state: "42501"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := databaseError("receipt fixture", &pgconn.PgError{Code: tc.state})
			if got := invalidReceiptData(err); got != tc.reject {
				t.Errorf("should reject the frame = %v, want %v", got, tc.reject)
			}
			if got := RetryableScanError(err); got != tc.retry {
				t.Errorf("should retry the organization scan = %v, want %v", got, tc.retry)
			}
		})
	}
	for _, err := range []error{ErrWritesLocked, context.DeadlineExceeded} {
		if invalidReceiptData(err) || !RetryableScanError(err) {
			t.Errorf("expected organization retry for %v", err)
		}
	}
	if RetryableScanError(errors.New("unclassified failure")) {
		t.Error("unclassified failure must reach process supervision")
	}
}
