//go:build integration && linux

package backup_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// checkManualHandover closes a result-unknown provider reissue through the local CLI (D-057 correction):
// exclusion refuses the open reissue, the handover closes it with an audited reason only when no other
// reissue of the account is in flight, and the account can then be excluded.
func checkManualHandover(t *testing.T, ctx context.Context, admin *pgx.Conn, cli restoreCLI, recoveryDSN string,
	actor ports.HumanSession, completed, account recovery.TargetRef,
) {
	t.Helper()
	held, queued := work.ID{31}, work.ID{33}
	seedProviderReissue(t, ctx, admin, actor, account, held, work.ID{32}, "Held", "result-unknown")
	seedProviderReissue(t, ctx, admin, actor, account, queued, work.ID{34}, "Queued", nil)
	ref := string(account.Reference())
	refuse := func(args ...string) {
		t.Helper()
		if output := cli.run(t, ctx, 1, args...); !bytes.Contains(output, []byte(recovery.ErrRestore.Error())) {
			t.Fatalf("restore %s was not refused as a recovery step: %s", args[0], output)
		}
	}
	refuse("exclude", ref, "--reason", "result-unknown reissue is still open")
	refuse("handover", string(completed.Reference()), "--reason", "a completed account has nothing to hand over")
	refuse("handover", ref, "--reason", "another reissue of the account is still queued")
	assertReissueClosed(t, ctx, admin, account, held, false)
	t.Run("RecoveryLoginClosesOnlyResultUnknownReissue", func(t *testing.T) {
		assertHandoverPolicy(t, ctx, recoveryDSN, account, held, queued)
	})
	_, err := admin.Exec(ctx, `UPDATE codename.operations SET phase='Cancelled', finished_at=now() WHERE org_id=$1 AND id=$2`,
		account.Organization, queued)
	must(t, err)
	const reason = "connector token revoked in the provider console"
	cli.run(t, ctx, 0, "handover", ref, "--reason", reason)
	assertReissueClosed(t, ctx, admin, account, held, true)
	assertHandoverAudit(t, ctx, admin, held, reason)
	cli.run(t, ctx, 0, "handover", ref, "--reason", "repeated after a lost response")
	assertHandoverAudit(t, ctx, admin, held, reason)
}

func seedProviderReissue(t *testing.T, ctx context.Context, admin *pgx.Conn, actor ports.HumanSession,
	account recovery.TargetRef, operation, plan work.ID, phase string, reason any,
) {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	binding, err := json.Marshal(map[string]any{"providerMaterial": postgres.ProviderMaterialBinding{Step: 1,
		Version: ports.SecretVersionRef{SecretID: work.ID{plan[0], 1}, VersionID: work.ID{plan[0], 2}, Purpose: "connector"},
		Account: account.ID, Target: work.ID{plan[0], 3}, Generation: 1, ExpiresAt: expires}})
	must(t, err)
	digest := []byte("r5-handover-" + plan.String())
	_, err = admin.Exec(ctx, `INSERT INTO codename.change_plans (org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,
		input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
		risk_level,impact,change_count,phase,expires_at)
		VALUES ($1,$2,$3,'human','recovery-provider-reissue','organization',$1,sha256($6),sha256($6),sha256($6),
		$4,'[]',1,1,3,'sensitive','instant',1,'Applied',$5)`,
		account.Organization, plan, work.ID(actor.Subject), binding, expires, digest)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.operations(org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
		action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,reason)
		VALUES ($1,$2,$3,sha256($5),$4,'organization',$1,'recovery-provider-reissue','organization','managed',$4,3,1,
		$6::codename.operation_phase,$7)`,
		account.Organization, operation, plan, work.ID(actor.Subject), digest, phase, reason)
	must(t, err)
}

func assertReissueClosed(t *testing.T, ctx context.Context, admin *pgx.Conn, account recovery.TargetRef, operation work.ID, closed bool) {
	t.Helper()
	var phase string
	var reason, failure *string
	var retry, finished *time.Time
	must(t, admin.QueryRow(ctx, `SELECT phase::text,reason,failure_class,retry_at,finished_at FROM codename.operations
		WHERE org_id=$1 AND id=$2`, account.Organization, operation).Scan(&phase, &reason, &failure, &retry, &finished))
	handedOver := phase == "Failed" && reason == nil && failure != nil && *failure == "external_manual_handover" &&
		retry == nil && finished != nil
	stillHeld := phase == "Held" && reason != nil && *reason == "result-unknown" && failure == nil && finished == nil
	if closed && !handedOver || !closed && !stillHeld {
		t.Fatalf("reissue %s: phase=%s reason=%v failure=%v finished=%v, want closed=%t", operation, phase, reason, failure, finished, closed)
	}
}

func assertHandoverAudit(t *testing.T, ctx context.Context, admin *pgx.Conn, operation work.ID, reason string) {
	t.Helper()
	var installs, orgs, observed, matched int
	must(t, admin.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM codename.installation_audit WHERE action='restore.handover' AND decision='allowed'
			AND safe_fields->>'reason'=$2 AND safe_fields->'operations' ? $1 AND safe_fields->>'stage'='awaiting-providers'),
		(SELECT count(*) FROM codename.audit_events WHERE action='restore.handover' AND safe_fields->>'reason'=$2
			AND safe_fields->'operations' ? $1 AND safe_fields->>'target' IS NOT NULL),
		(SELECT count(*) FROM codename.observation_stream_entries WHERE operation_id=$1::uuid AND phase='Failed'),
		(SELECT count(*) FROM codename.observation_stream_entries e JOIN codename.operations o
		    ON (o.org_id,o.id)=(e.org_id,e.operation_id) WHERE o.id=$1::uuid AND e.phase='Failed' AND e.observed_at=o.finished_at)`,
		operation.String(), reason).Scan(&installs, &orgs, &observed, &matched))
	if installs != 1 || orgs != 1 || observed != 1 || matched != 1 {
		t.Fatalf("handover evidence: installation audit=%d organization audit=%d observation=%d matching finish=%d",
			installs, orgs, observed, matched)
	}
}

func assertHandoverPolicy(t *testing.T, ctx context.Context, login string, account recovery.TargetRef, held, queued work.ID) {
	t.Helper()
	conn, err := pgx.Connect(ctx, login)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(ctx)) })
	tx, err := conn.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_recovery")
	must(t, err)
	_, err = tx.Exec(ctx, "SELECT set_config('app.installation_id',$1,true),set_config('app.org_id',$2,true)",
		installation.String(), account.Organization.String())
	must(t, err)
	const closeHeld = `UPDATE codename.operations SET phase='Failed',reason=NULL,retry_at=NULL,
		failure_class='external_manual_handover',finished_at=now() WHERE org_id=$1 AND id=$2`
	for _, test := range []struct {
		name, statement string
		operation       work.ID
		code            string
	}{
		{"queued reissue is not closed", closeHeld, queued, ""},
		{"held reissue cannot be resumed", "UPDATE codename.operations SET phase='Queued',reason=NULL WHERE org_id=$1 AND id=$2", held, "42501"},
		{"held reissue cannot be cancelled", "UPDATE codename.operations SET phase='Cancelled',reason=NULL,finished_at=now() WHERE org_id=$1 AND id=$2", held, "42501"},
		{"handover names its failure class", "UPDATE codename.operations SET phase='Failed',reason=NULL,failure_class='external_provider_unavailable',finished_at=now() WHERE org_id=$1 AND id=$2", held, "42501"},
		{"operation actor stays", "UPDATE codename.operations SET actor_id=org_id WHERE org_id=$1 AND id=$2", held, "42501"},
		{"observation needs a handed-over reissue", "INSERT INTO codename.observation_stream_entries(org_id,operation_id,phase,observed_at) VALUES ($1,$2,'Failed',now())", held, "42501"},
	} {
		savepoint, err := tx.Begin(ctx)
		must(t, err)
		result, err := savepoint.Exec(ctx, test.statement, account.Organization, test.operation)
		var failure *pgconn.PgError
		switch {
		case test.code == "" && (err != nil || result.RowsAffected() != 0):
			t.Errorf("%s: %v rows=%d", test.name, err, result.RowsAffected())
		case test.code != "" && (!errors.As(err, &failure) || failure.Code != test.code):
			t.Errorf("%s: got %v, want SQLSTATE %s", test.name, err, test.code)
		}
		must(t, savepoint.Rollback(ctx))
	}
	result, err := tx.Exec(ctx, closeHeld, account.Organization, held)
	if err != nil || result.RowsAffected() != 1 {
		t.Fatalf("the recovery login could not close the result-unknown reissue: %v rows=%d", err, result.RowsAffected())
	}
	assertClosedHandoverObservationPolicy(t, ctx, tx, account, held)
}

func assertClosedHandoverObservationPolicy(t *testing.T, ctx context.Context, tx pgx.Tx, account recovery.TargetRef, closed work.ID) {
	t.Helper()
	var finished time.Time
	must(t, tx.QueryRow(ctx, `SELECT finished_at FROM codename.operations WHERE org_id=$1 AND id=$2`,
		account.Organization, closed).Scan(&finished))
	for _, at := range []time.Time{finished, finished.Add(time.Second)} {
		savepoint, err := tx.Begin(ctx)
		must(t, err)
		_, err = savepoint.Exec(ctx, `INSERT INTO codename.observation_stream_entries (org_id,operation_id,phase,observed_at)
			VALUES ($1,$2,'Failed',$3)`, account.Organization, closed, at)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Errorf("direct observation (matches finish: %t): got %v, want SQLSTATE 42501", at.Equal(finished), err)
		}
		must(t, savepoint.Rollback(ctx))
	}
}
