package postgres

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestRequiredLookupError(t *testing.T) {
	if err := requiredLookupError(nil); err != nil {
		t.Fatalf("successful lookup returned %v", err)
	}
	if err := requiredLookupError(fmt.Errorf("select row: %w", pgx.ErrNoRows)); !errors.Is(err, errcode.RES001) {
		t.Fatalf("missing row returned %v", err)
	}
	cause := errors.New("fixture query error")
	if err := requiredLookupError(cause); !errors.Is(err, cause) {
		t.Fatalf("lookup lost query error: %v", err)
	}
}

func TestPostgresIDs(t *testing.T) {
	first, second := ports.ID{1}, ports.ID{2}
	input := []pgtype.UUID{postgresID(second), {}, postgresID(first)}
	if ids := postgresIDs(input); !slices.Equal(ids, []ports.ID{second, {}, first}) {
		t.Fatalf("unexpected ID order: %v", ids)
	}
	if ids := postgresIDs(nil); ids == nil || len(ids) != 0 {
		t.Fatalf("expected a non-nil empty slice, got %#v", ids)
	}
}
