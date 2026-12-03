package postgres

import (
	"errors"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRegistryCollectionCheckViolationHasScopedConflict(t *testing.T) {
	const requestID = "00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct {
		state, message string
		want           errcode.Code
	}{
		{"23514", "manifest is reserved for collection", errcode.RES002},
		{"23514", "other check violation", errcode.PLATFORM001},
		{"23503", "manifest is reserved for collection", errcode.PLATFORM001},
	} {
		cause := &pgconn.PgError{Code: tc.state, Message: tc.message, Detail: "private database detail"}
		err := databaseError("could not persist registry reference", cause)
		problem, problemErr := errcode.ToProblem(err, requestID)
		if problemErr != nil || problem.Code != tc.want || !errors.Is(err, cause) {
			t.Fatalf("SQLSTATE %s 분류 불일치: %+v, %v", tc.state, problem, problemErr)
		}
		if strings.Contains(problem.Detail, cause.Detail) ||
			strings.Contains(problem.Detail, "수집이 끝난 뒤") != (tc.want == errcode.RES002) {
			t.Fatalf("안전한 충돌 안내 불일치: %q", problem.Detail)
		}
	}
}
