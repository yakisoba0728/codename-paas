//go:build integration

package docker_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (f *r2Fixture) assertQuarantinePolicies() {
	f.t.Helper()
	for _, role := range []string{"api", "signer"} {
		f.t.Run(role+" quarantine policy", func(t *testing.T) {
			conn := must(pgx.Connect(f.ctx, f.dsns[role]))
			defer func() { check(t, conn.Close(f.ctx)) }()
			_, err := conn.Exec(f.ctx, "SET ROLE "+pgx.Identifier{"codename_" + role}.Sanitize())
			check(t, err)
			_, err = conn.Exec(f.ctx, "SELECT set_config('app.org_id',$1,false), set_config('app.installation_id',$2,false)", r2Org, r2Installation)
			check(t, err)
			checkQuarantinePolicyStatements(t, f, conn, role)
		})
	}
}

func checkQuarantinePolicyStatements(t *testing.T, f *r2Fixture, conn *pgx.Conn, role string) {
	t.Helper()
	const insert = `INSERT INTO codename.agent_identity_quarantines
(installation_id, org_id, agent_id, trust_generation, enrollment_generation,
 previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address)
VALUES ($1,$2,$3,1,2,sha256('policy-before'),'192.0.2.11',sha256('policy-after'),'192.0.2.12')`
	const update = `UPDATE codename.agent_identity_quarantines SET released_at=released_at WHERE org_id=$1 AND agent_id=$2`
	if role == "api" {
		tag, err := conn.Exec(f.ctx, update+" AND released_at IS NOT NULL", r2Org, r2Agent)
		check(t, err)
		if tag.RowsAffected() != 0 {
			t.Fatal("API updated a released incident")
		}
		_, err = conn.Exec(f.ctx, update+" AND released_at IS NULL", r2Org, r2Agent)
		assertQuarantinePolicyError(t, err, "quarantine_release_once")
		_, err = conn.Exec(f.ctx, insert, r2Installation, r2Org, r2Agent)
		assertQuarantinePolicyError(t, err, "")
		return
	}
	_, err := conn.Exec(f.ctx, update, r2Org, r2Agent)
	assertQuarantinePolicyError(t, err, "")
	_, err = conn.Exec(f.ctx, `
INSERT INTO codename.agent_identity_quarantines
    (installation_id, org_id, agent_id, trust_generation, enrollment_generation,
     previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address,
     detected_at, released_at, released_by, release_operation_id, release_mfa_challenge_id)
SELECT installation_id, org_id, agent_id, trust_generation, enrollment_generation+1,
       previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address,
       detected_at, released_at, released_by, release_operation_id, release_mfa_challenge_id
FROM codename.agent_identity_quarantines WHERE org_id=$1 AND agent_id=$2 AND released_at IS NOT NULL`, r2Org, r2Agent)
	assertQuarantinePolicyError(t, err, "quarantine_record")
	tx := must(conn.Begin(f.ctx))
	defer func() { _ = tx.Rollback(f.ctx) }()
	const fresh = `INSERT INTO codename.agent_identity_quarantines
(installation_id, org_id, agent_id, trust_generation, enrollment_generation,
 previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address)
SELECT installation_id, org_id, agent_id, trust_generation, enrollment_generation+1,
       previous_certificate_fingerprint, previous_remote_address, incoming_certificate_fingerprint, incoming_remote_address
FROM codename.agent_identity_quarantines WHERE org_id=$1 AND agent_id=$2 AND released_at IS NULL
RETURNING incident_id::text`
	var incident string
	check(t, tx.QueryRow(f.ctx, fresh, r2Org, r2Agent).Scan(&incident))
	if incident == "" {
		t.Fatal("signer did not receive a generated incident ID")
	}
}

func assertQuarantinePolicyError(t *testing.T, err error, policy string) {
	t.Helper()
	var db *pgconn.PgError
	if !errors.As(err, &db) || db.Code != "42501" || !strings.Contains(db.Message, policy) {
		t.Fatalf("expected permission denial for %q, got %v", policy, err)
	}
}
