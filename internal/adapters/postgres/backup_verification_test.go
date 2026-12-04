package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type verificationWrites struct {
	sqlgen.DBTX
	code  string
	phase string
}

func (db *verificationWrites) Exec(_ context.Context, query string, args ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.Contains(query, "-- name: RecordBackupVerification"):
		db.code = args[len(args)-1].(pgtype.Text).String
	case strings.Contains(query, "-- name: FinishBackupVerification"):
		db.phase = args[3].(string)
	default:
		return pgconn.CommandTag{}, fmt.Errorf("unexpected query: %s", query)
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

func TestBackupVerificationRecordsFailureWithoutChangingPhaseOnTransientError(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failure     error
		code, phase string
	}{
		{"unverified", errcode.WORK002, string(errcode.WORK002), ""},
		{"unverified with remote cause", errcode.New(errcode.WORK002, errcode.BACKUP001), string(errcode.WORK002), ""},
		{"integrity failure", errcode.BACKUP001, string(errcode.BACKUP001), "VerifyFailed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &verificationWrites{}
			if err := recordBackupVerification(t.Context(), sqlgen.New(db), pgtype.UUID{}, pgtype.UUID{}, BackupJob{}, tc.failure); err != nil {
				t.Fatal(err)
			}
			if db.code != tc.code || db.phase != tc.phase {
				t.Fatalf("code=%q phase=%q, want %q %q", db.code, db.phase, tc.code, tc.phase)
			}
		})
	}
}
