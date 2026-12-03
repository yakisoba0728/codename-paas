package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestTenantProjectScopeFiltersSiblingProject(t *testing.T) {
	ctx, store := openFixture(t, API)
	ref := scopeA.Ref()
	sibling, err := (id.Random{}).New()
	requireOK(t, err)
	ref.ProjectID = workID(projectA)
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeProject, ref)
	requireOK(t, err)
	rollback := errors.New("discard fixture project")
	err = store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		if err := insertProject(ctx, tx, orgA, sibling.String(), "sibling"); err != nil {
			return err
		}
		name, err := tx.Projects().ProjectName(ctx, workID(projectA))
		if err != nil || name != "proj-a" {
			t.Fatalf("project in scope = %q, %v", name, err)
		}
		name, err = tx.Projects().ProjectName(ctx, sibling)
		if name != "" || !errors.Is(err, ErrNotFound) {
			t.Fatalf("sibling project = %q, %v", name, err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("unexpected transaction result: %v", err)
	}
}

func TestDatabaseErrorSeparatesRetryClassificationFromPublicMessage(t *testing.T) {
	const message = "fixture operation failed"
	for _, tc := range []struct {
		name  string
		cause error
		retry bool
	}{
		{"context deadline", context.DeadlineExceeded, true},
		{"lock timeout", &pgconn.PgError{Code: "55P03", Message: "private detail"}, true},
		{"statement cancellation", &pgconn.PgError{Code: "57014", Message: "private detail"}, true},
		{"privilege denial", &pgconn.PgError{Code: "42501", Message: "private detail"}, false},
		{"context cancel", context.Canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := databaseError(message, tc.cause)
			if !errors.Is(err, tc.cause) || errors.Is(err, errcode.PLATFORM002) != tc.retry {
				t.Fatalf("classification = %v, retry = %t", err, tc.retry)
			}
			if !strings.Contains(err.Error(), message) || strings.Contains(err.Error(), tc.cause.Error()) {
				t.Fatalf("unexpected public message: %q", err)
			}
		})
	}
}
