//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// seed.sql: organization A, its docker target and its approved workload agent at trust generation 1,
// organization B's agent, and organization A's unbound token enrollment.
const (
	returnOrg         = "00000000-0000-4000-8000-00000000000a"
	returnTarget      = "00000000-0000-4000-8000-0000000000a5"
	returnAgent       = "00000000-0000-4000-8000-0000000000a6"
	returnOtherAgent  = "00000000-0000-4000-8000-0000000000b6"
	returnOtherTarget = "00000000-0000-4000-8000-0000000000b5"
	returnToken       = "00000000-0000-4000-8000-0000000000a7"
	// returnRevoked is a revoked agent of organization A's target that this test adds.
	returnRevoked = "00000000-0000-4000-8000-0000000000f6"
)

// TestPostgresReturnRequestBoundary checks the signer's return request rights (D5): it may record only
// a Pending, unapproved request of an existing agent with that agent's target, roles and trust
// generation, may not write any other enrollment column, keeps one open request per agent, and may
// close only an expired open request. A revocation is final for every role.
func TestPostgresReturnRequestBoundary(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	dsns := provision(t, ctx, admin, dsn)
	checkRoundTrip(t, ctx, admin, root, dsns)
	runSQLFixture(t, ctx, admin, dsns, "seed.sql")
	_, err = admin.Exec(ctx, `
INSERT INTO codename.agents (org_id,id,target_id,approved_roles,public_key_fingerprint,delivery_public_key,
    enrollment_generation,trust_generation,approved_at,revoked_at)
VALUES ($1,$2,$3,'{workload}',sha256('revoked-agent'::bytea),sha256('revoked-delivery'::bytea),1,1,now(),now())`,
		returnOrg, returnRevoked, returnTarget)
	require(t, err)
	b := returnBoundary{ctx: ctx, admin: admin, signer: connect(t, ctx, dsns["signer"]), api: connect(t, ctx, dsns["api"])}
	b.bind(t, b.signer, "codename_signer")
	b.bind(t, b.api, "codename_api")
	t.Run("InsertPolicy", b.checkInsertPolicy)
	t.Run("InsertColumns", b.checkInsertColumns)
	live := b.checkOneLiveRequest(t)
	t.Run("Close", func(t *testing.T) { b.checkClose(t, live) })
	t.Run("ApprovalRequest", b.checkApprovalRequest)
}

type returnBoundary struct {
	ctx                context.Context
	admin, signer, api *pgx.Conn
}

func (b returnBoundary) bind(t *testing.T, conn *pgx.Conn, role string) {
	t.Helper()
	execute(t, b.ctx, conn, "SET ROLE "+role)
	_, err := conn.Exec(b.ctx, "SELECT set_config('app.org_id',$1,false)", returnOrg)
	require(t, err)
}

// insertRequest inserts a return request as the signer. Each override replaces the SQL value of a
// column, and an empty value leaves the column out.
func (b returnBoundary) insertRequest(id work.ID, override map[string]string) error {
	columns := map[string]string{
		"org_id": "'" + returnOrg + "'", "id": "$1::uuid", "target_id": "'" + returnTarget + "'",
		"agent_id": "'" + returnAgent + "'", "requested_roles": "'{workload}'",
		"token_mac":   "sha256(convert_to('codename/return-request/v1:' || $1::uuid::text,'UTF8'))",
		"consumed_at": "statement_timestamp()", "csr_der": `'\x30820001'::bytea`, "csr_fingerprint": `sha256('\x30820001'::bytea)`,
		"delivery_public_key": "sha256('return-delivery'::bytea)", "trust_generation": "1",
		"expires_at": "statement_timestamp()+interval '24 hours'", "phase": "'Pending'",
	}
	maps.Copy(columns, override)
	var names, values []string
	for _, name := range slices.Sorted(maps.Keys(columns)) {
		if columns[name] != "" {
			names, values = append(names, name), append(values, columns[name])
		}
	}
	_, err := b.signer.Exec(b.ctx, fmt.Sprintf("INSERT INTO codename.enrollments (%s) VALUES (%s)",
		strings.Join(names, ","), strings.Join(values, ",")), id.String())
	return err
}

func (b returnBoundary) checkInsertPolicy(t *testing.T) {
	for label, override := range map[string]map[string]string{
		"approved phase":           {"phase": "'Approved'"},
		"denied phase":             {"phase": "'Denied'"},
		"no agent":                 {"agent_id": ""},
		"other roles":              {"requested_roles": "'{builder}'"},
		"other trust generation":   {"trust_generation": "2"},
		"other organization agent": {"agent_id": "'" + returnOtherAgent + "'", "target_id": "'" + returnOtherTarget + "'"},
		"chosen token MAC":         {"token_mac": "sha256('token'::bytea)"},
		"unsubmitted request":      {"consumed_at": ""},
		"foreign CSR fingerprint":  {"csr_fingerprint": "sha256('other'::bytea)"},
		"no sealing key":           {"delivery_public_key": ""},
		"lifetime beyond 24 hours": {"expires_at": "statement_timestamp()+interval '24 hours 1 second'"},
		"already expired":          {"expires_at": "statement_timestamp()"},
		"revoked agent":            {"agent_id": "'" + returnRevoked + "'"},
	} {
		expectSQLState(t, label, b.insertRequest(work.ID{1}, override), "42501", "row-level security")
	}
}

func (b returnBoundary) checkInsertColumns(t *testing.T) {
	for column, value := range map[string]string{
		"request_approved_at": "statement_timestamp()", "request_approved_by": "'00000000-0000-4000-8000-0000000000a1'",
		"revoked_at": "statement_timestamp()", "generation": "1", "poll_challenge_mac": "sha256('poll'::bytea)",
		"issued_at": "statement_timestamp()",
	} {
		expectSQLState(t, column, b.insertRequest(work.ID{2}, map[string]string{column: value}), "42501", "permission denied")
	}
}

func (b returnBoundary) checkOneLiveRequest(t *testing.T) work.ID {
	t.Helper()
	live := work.ID{3}
	require(t, b.insertRequest(live, nil))
	expectSQLState(t, "second live request", b.insertRequest(work.ID{4}, nil), "23505", "enrollments_open_return")
	t.Log("서명자는 에이전트의 대상·역할·신뢰 세대로 Pending 복귀 요청 하나만 기록하고 다른 열은 쓰지 못함")
	return live
}

func (b returnBoundary) checkClose(t *testing.T, live work.ID) {
	revoke := func(id string) error {
		tag, err := b.signer.Exec(b.ctx, "UPDATE codename.enrollments SET revoked_at=statement_timestamp() WHERE org_id=$1 AND id=$2",
			returnOrg, id)
		if err == nil && tag.RowsAffected() != 1 {
			return fmt.Errorf("signer revoked %d rows", tag.RowsAffected())
		}
		return err
	}
	expectSQLState(t, "live request", revoke(live.String()), "42501", "row-level security")
	expectSQLState(t, "token enrollment", revoke(returnToken), "42501", "row-level security")
	for column, value := range map[string]string{"phase": "'Approved'", "expires_at": "statement_timestamp()", "generation": "2"} {
		_, err := b.signer.Exec(b.ctx, "UPDATE codename.enrollments SET "+column+"="+value+" WHERE org_id=$1 AND id=$2", returnOrg, live.String())
		expectSQLState(t, "update "+column, err, "42501", "permission denied")
	}
	_, err := b.admin.Exec(b.ctx, `UPDATE codename.enrollments SET expires_at=statement_timestamp()-interval '1 second'
WHERE org_id=$1 AND id=$2`, returnOrg, live.String())
	require(t, err)
	require(t, revoke(live.String()))
	_, err = b.signer.Exec(b.ctx, "UPDATE codename.enrollments SET revoked_at=NULL WHERE org_id=$1 AND id=$2", returnOrg, live.String())
	expectSQLState(t, "reopened request", err, "23514", "revocation is final")
	expectSQLState(t, "revoked again", revoke(live.String()), "23514", "revocation is final")
	_, err = b.admin.Exec(b.ctx, "UPDATE codename.enrollments SET revoked_at=NULL WHERE org_id=$1 AND id=$2", returnOrg, live.String())
	expectSQLState(t, "owner reopened request", err, "23514", "revocation is final")
	require(t, b.insertRequest(work.ID{5}, nil))
	t.Log("서명자는 만료된 열린 요청만 닫고, 폐기는 어떤 역할도 되돌리지 못하며, 닫은 뒤 새 요청을 기록함")
}

// checkApprovalRequest checks that a return approval must name its request and only a return
// approval may name a quarantine incident.
func (b returnBoundary) checkApprovalRequest(t *testing.T) {
	insert := func(purpose, csr, enrollment, incident string) error {
		_, err := b.api.Exec(b.ctx, fmt.Sprintf(`
INSERT INTO codename.agent_replacement_approvals (org_id,id,agent_id,purpose,enrollment_generation,trust_generation,
    previous_certificate,previous_key_id,new_key_id,csr_digest,intent_digest,approver_id,approver_session_id,
    mfa_challenge_id,expires_at,enrollment_id,quarantine_incident_id)
VALUES ($1,gen_random_uuid(),$2,'%s',1,1,sha256('a'::bytea),sha256('b'::bytea),sha256('c'::bytea),%s,sha256('d'::bytea),
    gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),now()+interval '1 hour',%s,%s)`, purpose, csr, enrollment, incident),
			returnOrg, returnAgent)
		return err
	}
	expectSQLState(t, "return without request", insert("return", "sha256('csr'::bytea)", "NULL", "NULL"), "23514", "")
	expectSQLState(t, "rotation with request", insert("rotate", "NULL", "gen_random_uuid()", "NULL"), "23514", "")
	expectSQLState(t, "rotation with incident", insert("rotate", "NULL", "NULL", "gen_random_uuid()"), "23514", "")
}

func expectSQLState(t *testing.T, label string, err error, code, message string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || !strings.Contains(pgErr.Message, message) {
		t.Fatalf("%s: got %v, want SQLSTATE %s containing %q", label, err, code, message)
	}
}
