//go:build linux && integration

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

// The fault commands give test/e2e/faults.py the database half of each injected failure. Process, network and
// PostgreSQL container faults stay in Python; these commands only move stored state the harness has to observe.

// clockTables are the org-scoped rows whose stored instants the fake clock may move. Every timestamptz column of a
// matching row moves by the same amount so CHECK constraints between them keep holding.
var clockTables = map[string]bool{"api_tokens": true, "change_plans": true}

func (p *controlPlane) fault(command planeCommand) (any, error) {
	switch command.Op {
	case "route":
		return p.route(command.Address)
	case "reconnect":
		return p.reconnect(command.Address)
	case "connectionLimit":
		return p.connectionLimit(command.Limit)
	case "tenantLock":
		return p.tenantLock(command.Hold)
	case "settle":
		return p.settle()
	case "state":
		return p.state()
	case "advance":
		return p.advance(command.Table, command.ID, command.Seconds)
	case "githubSource":
		return p.githubSource()
	case "github":
		return p.github()
	case "cancelTriggeredFixture":
		return p.cancelTriggeredFixture(command.ID, command.Transition)
	case "backupStorage":
		return p.backupStorage(command)
	}
	return nil, errors.New("unknown command")
}

func withAddress(dsn, address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" {
		return "", errors.New("fault routes stay on IPv4 loopback")
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	parsed.Host = address
	return parsed.String(), nil
}

// route points the API DSN file at a fault proxy or back at PostgreSQL; the API reads it only when it starts.
func (p *controlPlane) route(address string) (any, error) {
	dsn, err := withAddress(p.apiDSN, address)
	if err != nil {
		return nil, err
	}
	return map[string]string{"route": address}, os.WriteFile(p.dsnFile, []byte(dsn), 0o600)
}

// reconnect follows PostgreSQL to the host port Docker assigned after a container restart.
func (p *controlPlane) reconnect(address string) (any, error) {
	dsn, err := withAddress(p.adminDSN, address)
	if err != nil {
		return nil, err
	}
	conn, err := pgx.Connect(p.ctx, dsn)
	if err != nil {
		return nil, err
	}
	_ = p.admin.Close(p.ctx)
	p.admin, p.adminDSN = conn, dsn
	return map[string]string{"admin": address}, nil
}

// connectionLimit exhausts the API login's connection slots; 0 also ends the sessions the API pool already holds.
func (p *controlPlane) connectionLimit(limit int) (any, error) {
	if limit < -1 {
		return nil, errors.New("connection limit below -1")
	}
	if _, err := p.admin.Exec(p.ctx, "ALTER ROLE api_login CONNECTION LIMIT "+strconv.Itoa(limit)); err != nil {
		return nil, err
	}
	var sessions, terminated int64
	if limit == 0 {
		// The timeout makes pg_terminate_backend return only once each session has exited, so the API's next use of a
		// pooled connection meets a closed session rather than racing its exit.
		err := p.admin.QueryRow(p.ctx, `SELECT count(*), count(*) FILTER (WHERE pg_terminate_backend(pid, 10000))
FROM pg_stat_activity WHERE usename='api_login'`).Scan(&sessions, &terminated)
		if err != nil {
			return nil, err
		}
		if terminated != sessions {
			return nil, fmt.Errorf("%d of %d API sessions did not exit", sessions-terminated, sessions)
		}
	}
	return map[string]int64{"limit": int64(limit), "terminated": terminated}, nil
}

// tenantLock holds the advisory lock every API read-write tenant transaction takes first (LockPlanKey).
func (p *controlPlane) tenantLock(hold bool) (any, error) {
	if hold == (p.lock != nil) {
		return nil, errors.New("tenant lock is already in that state")
	}
	if !hold {
		// Rollback returns once PostgreSQL has ended the transaction, so the lock is free before the reply.
		lock := p.lock
		p.lock = nil
		err := lock.Rollback(p.ctx)
		return map[string]bool{"held": false}, errors.Join(err, lock.Conn().Close(p.ctx))
	}
	conn, err := pgx.Connect(p.ctx, p.adminDSN)
	if err != nil {
		return nil, err
	}
	tx, err := conn.Begin(p.ctx)
	if err == nil {
		_, err = tx.Exec(p.ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))", "api-tenant/"+p.org)
	}
	if err != nil {
		_ = conn.Close(p.ctx)
		return nil, err
	}
	p.lock = tx
	return map[string]bool{"held": true}, nil
}

// settle waits until no transaction holds the organization's mutation lock. Every API write transaction takes it
// first, so it is free exactly when PostgreSQL has ended a write transaction the harness severed or abandoned.
func (p *controlPlane) settle() (any, error) {
	started := time.Now()
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	if _, err := tx.Exec(p.ctx, "SET LOCAL lock_timeout = '30s'"); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(p.ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))", "api-tenant/"+p.org); err != nil {
		return nil, err
	}
	waited := time.Since(started)
	return map[string]int64{"waitedMs": waited.Milliseconds()}, tx.Rollback(p.ctx)
}

type planeState struct {
	Plans         int64  `json:"plans"`
	Operations    int64  `json:"operations"`
	AuditEvents   int64  `json:"auditEvents"`
	Generation    int64  `json:"generation"`
	LastPlan      string `json:"lastPlan"`
	LastOperation string `json:"lastOperation"`
	// APIConnections counts the API login's sessions: the connections its pool holds while no request is in flight.
	APIConnections int64 `json:"apiConnections"`
}

// state counts the rows an acceptance can leave behind so the harness can prove a failed attempt left none.
func (p *controlPlane) state() (any, error) {
	var state planeState
	err := p.admin.QueryRow(p.ctx, `SELECT
 (SELECT count(*) FROM codename.change_plans WHERE org_id=$1),
 (SELECT count(*) FROM codename.operations WHERE org_id=$1),
 (SELECT count(*) FROM codename.audit_events WHERE org_id=$1),
 (SELECT policy_generation FROM codename.organizations WHERE id=$1),
 COALESCE((SELECT id::text FROM codename.change_plans WHERE org_id=$1 ORDER BY created_at DESC, id DESC LIMIT 1), ''),
 COALESCE((SELECT id::text FROM codename.operations WHERE org_id=$1 ORDER BY created_at DESC, id DESC LIMIT 1), ''),
 (SELECT count(*) FROM pg_stat_activity WHERE usename='api_login')`, p.org).
		Scan(&state.Plans, &state.Operations, &state.AuditEvents, &state.Generation, &state.LastPlan, &state.LastOperation,
			&state.APIConnections)
	return state, err
}

// advance is the fake clock: the product reads wall time only through PostgreSQL now() and its own clock, so the
// harness ages stored instants instead. Triggers that keep rows immutable are bypassed for this one transaction.
func (p *controlPlane) advance(table, row string, seconds int64) (any, error) {
	if !clockTables[table] || seconds <= 0 || row == "" {
		return nil, errors.New("fake clock needs an allowed table, a row and a positive step")
	}
	rows, err := p.admin.Query(p.ctx, `SELECT column_name::text FROM information_schema.columns
WHERE table_schema='codename' AND table_name=$1 AND data_type='timestamp with time zone' ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(columns) == 0 {
		return nil, errors.Join(err, errors.New("no timestamp columns"))
	}
	assignments := make([]string, len(columns))
	for index, column := range columns {
		name := pgx.Identifier{column}.Sanitize()
		assignments[index] = name + "=" + name + "-make_interval(secs => $3)"
	}
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	if _, err := tx.Exec(p.ctx, "SET LOCAL session_replication_role = replica"); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(p.ctx, "UPDATE "+pgx.Identifier{"codename", table}.Sanitize()+" SET "+strings.Join(assignments, ",")+
		" WHERE org_id=$1 AND id::text=$2", p.org, row, float64(seconds))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, errors.New("fake clock row not found")
	}
	return map[string]any{"table": table, "columns": columns, "seconds": seconds}, tx.Commit(p.ctx)
}

func (p *controlPlane) owner() error {
	if p.org != "" {
		return nil
	}
	return p.admin.QueryRow(p.ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1",
		p.installation.String()).Scan(&p.org)
}

// githubSource mirrors the integration webhook seed: the public profile, one approved source and one application
// bound to it. The fixture uses the source UID as its hook ID.
func (p *controlPlane) githubSource() (any, error) {
	if err := p.owner(); err != nil {
		return nil, err
	}
	ids, err := freshIDs("project", "environment", "app", "keyRef", "hookRef", "keyVersion", "hookVersion", "source")
	if err != nil {
		return nil, err
	}
	ids["hook"] = ids["source"]
	statements := []seedStatement{
		{"UPDATE codename.installations SET access_profile='public', issuance_locked=false WHERE id=$1", []any{p.installation.String()}},
		{"INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'ch12')", []any{p.org, ids["project"]}},
		{"INSERT INTO codename.environments (org_id,project_id,id,name) VALUES ($1,$2,$3,'ch12')", []any{p.org, ids["project"], ids["environment"]}},
		{`INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES ($1,$2,$3,$4,'ch12-app',decode(repeat('55',32),'hex'),'{}')`, []any{p.org, ids["project"], ids["environment"], ids["app"]}},
		{"INSERT INTO codename.secret_refs (org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'GITHUB_APP_KEY','file'),($1,$3,'GITHUB_HOOK','file')",
			[]any{p.org, ids["keyRef"], ids["hookRef"]}},
		{`INSERT INTO codename.secret_versions (org_id,id,secret_id,version_no,purpose)
VALUES ($1,$2,$3,1,'source-key'),($1,$4,$5,1,'webhook')`, []any{p.org, ids["keyVersion"], ids["keyRef"], ids["hookVersion"], ids["hookRef"]}},
		{`INSERT INTO codename.source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,approved_branch,
private_key_version_id,webhook_secret_version_id) VALUES ($1,$2,'ch12-source','11','12','13','main',$3,$4)`,
			[]any{p.org, ids["source"], ids["keyVersion"], ids["hookVersion"]}},
		{"INSERT INTO codename.source_hook_index (hook_id,org_id,source_id) VALUES ($1,$2,$3)", []any{ids["hook"], p.org, ids["source"]}},
		{"UPDATE codename.applications SET source_id=$3 WHERE org_id=$1 AND id=$2", []any{p.org, ids["app"], ids["source"]}},
	}
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	for index, statement := range statements {
		if _, err := tx.Exec(p.ctx, statement.query, statement.args...); err != nil {
			return nil, errors.Join(errors.New("github seed statement "+strconv.Itoa(index)), err)
		}
	}
	ids["org"] = p.org
	return ids, tx.Commit(p.ctx)
}

type githubTransition struct {
	Number   int64  `json:"number"`
	SHA      string `json:"sha"`
	Delivery string `json:"delivery"`
}

type githubState struct {
	Deliveries         map[string]int64   `json:"deliveries"`
	Processed          int64              `json:"processed"`
	Transitions        []githubTransition `json:"transitions"`
	Head               string             `json:"head"`
	HeadNumber         int64              `json:"headNumber"`
	Triggered          int64              `json:"triggered"`
	DeferredTransition int64              `json:"deferredTransition"`
}

// github reports what receipt and head admission stored: deliveries by ID, every transition and the triggered builds.
func (p *controlPlane) github() (any, error) {
	state := githubState{Deliveries: map[string]int64{}}
	rows, err := p.admin.Query(p.ctx, "SELECT delivery_id::text, count(*) FROM codename.webhook_deliveries WHERE org_id=$1 GROUP BY 1", p.org)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var delivery string
		var count int64
		if err := rows.Scan(&delivery, &count); err != nil {
			rows.Close()
			return nil, err
		}
		state.Deliveries[delivery] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = p.admin.Query(p.ctx, `SELECT transition_no::bigint, observed_sha, COALESCE(delivery_id::text,'')
FROM codename.trigger_observations WHERE org_id=$1 ORDER BY transition_no`, p.org)
	if err != nil {
		return nil, err
	}
	state.Transitions, err = pgx.CollectRows(rows, pgx.RowToStructByPos[githubTransition])
	if err != nil {
		return nil, err
	}
	err = p.admin.QueryRow(p.ctx, `SELECT
 (SELECT count(*) FROM codename.webhook_deliveries WHERE org_id=$1 AND processed_at IS NOT NULL),
 COALESCE((SELECT head_sha FROM codename.trigger_observation_heads WHERE org_id=$1), ''),
 COALESCE((SELECT transition_no::bigint FROM codename.trigger_observation_heads WHERE org_id=$1), 0),
 (SELECT count(*) FROM codename.operations WHERE org_id=$1 AND authority='github-trigger'),
 COALESCE((SELECT transition_no::bigint FROM codename.deferred_github_triggers WHERE org_id=$1), 0)`, p.org).
		Scan(&state.Processed, &state.Head, &state.HeadNumber, &state.Triggered, &state.DeferredTransition)
	return state, err
}

// The API-only fixture has no rollout worker. Cancel exactly the queued build
// for the transition before asking the API to admit another build on the app.
func (p *controlPlane) cancelTriggeredFixture(source string, transition int64) (any, error) {
	var operation string
	err := p.admin.QueryRow(p.ctx, `UPDATE codename.operations o SET phase='Cancelled',finished_at=clock_timestamp()
FROM codename.trigger_observations t
WHERE (t.org_id,t.source_id,t.transition_no)=($1,$2,$3) AND (o.org_id,o.trigger_ref)=(t.org_id,t.id)
  AND o.authority='github-trigger' AND o.phase='Queued' AND o.finished_at IS NULL
RETURNING o.id::text`, p.org, source, transition).Scan(&operation)
	return map[string]string{"operation": operation}, err
}

// intakeStep is the harness's wire form of one worker head lookup step: begin a lookup of the approved branch, or
// complete one under its fence with what GitHub answered (a head, 304 Not Modified with the stored ETag, or a failure).
type intakeStep struct {
	Op           string `json:"op"`
	Organization string `json:"org"`
	Source       string `json:"source"`
	Ref          string `json:"ref"`
	Fence        uint64 `json:"fence,omitempty"`
	Delivery     string `json:"delivery,omitempty"`
	SHA          string `json:"sha,omitempty"`
	ETag         string `json:"etag,omitempty"`
	NotModified  bool   `json:"notModified,omitempty"`
	Failed       bool   `json:"failed,omitempty"`
}

// intakeOutcome is what the API answered: the fence a begin was given (zero when a live lookup must look again) or,
// for a completion, whether it was accepted and admitted and the fence of the lookup it asks for next.
type intakeOutcome struct {
	Fence    uint64 `json:"fence"`
	ETag     string `json:"etag"`
	Accepted bool   `json:"accepted"`
	Admitted bool   `json:"admitted"`
	Error    string `json:"error,omitempty"`
}

func (s intakeStep) key() (ports.GitHubLookupKey, error) {
	org, err := work.ParseID(s.Organization)
	if err != nil {
		return ports.GitHubLookupKey{}, err
	}
	source, err := work.ParseID(s.Source)
	if err != nil {
		return ports.GitHubLookupKey{}, err
	}
	return ports.GitHubLookupKey{Organization: org, Source: ports.SourceConnectionRef(source), Ref: ports.ApprovedGitRef(s.Ref)}, nil
}

func (s intakeStep) run(ctx context.Context, client *cpipc.GitHubIntakeClient) (intakeOutcome, error) {
	key, err := s.key()
	if err != nil {
		return intakeOutcome{}, err
	}
	switch s.Op {
	case "begin":
		fence, err := client.Begin(ctx, key)
		return intakeOutcome{Fence: uint64(fence.Number), ETag: fence.ETag}, err
	case "complete":
		head := ports.GitHubHeadObservation{Organization: key.Organization, Fence: work.Generation(s.Fence), ETag: s.ETag,
			NotModified: s.NotModified, Failed: s.Failed, Revision: ports.SourceRevision{Source: key.Source, Ref: key.Ref, Commit: s.SHA}}
		if s.Delivery != "" {
			if head.Delivery, err = work.ParseID(s.Delivery); err != nil {
				return intakeOutcome{}, err
			}
		}
		result, err := client.Complete(ctx, head)
		return intakeOutcome{Fence: uint64(result.Next.Number), ETag: result.Next.ETag, Accepted: result.Accepted,
			Admitted: result.Admitted}, err
	}
	return intakeOutcome{}, fmt.Errorf("unknown intake step %q", s.Op)
}

type intakeBatch struct {
	Steps      []intakeStep `json:"steps"`
	Concurrent bool         `json:"concurrent"`
}

// TestGitHubIntakePeer runs inside a container as the worker UID so the API's peer-credential check accepts it. It
// runs one batch of lookup steps read from stdin, concurrently when asked, and prints one outcome per step.
func TestGitHubIntakePeer(t *testing.T) {
	socket, peer := os.Getenv("CN_E2E_INTAKE_SOCKET"), os.Getenv("CN_E2E_INTAKE_API_UID")
	if socket == "" || peer == "" {
		t.Skip("cross-UID GitHub intake peer")
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	require(t, err)
	client, err := cpipc.NewGitHubIntakeClient(cpipc.Endpoint{Path: socket, PeerUID: uint32(uid)})
	require(t, err)
	var batch intakeBatch
	require(t, json.NewDecoder(bufio.NewReader(os.Stdin)).Decode(&batch))
	outcomes := make([]intakeOutcome, len(batch.Steps))
	step := func(ctx context.Context, index int) {
		outcome, err := batch.Steps[index].run(ctx, client)
		if err != nil {
			outcome = intakeOutcome{Error: err.Error()}
		}
		outcomes[index] = outcome
	}
	if batch.Concurrent {
		var group sync.WaitGroup
		for index := range batch.Steps {
			group.Go(func() { step(t.Context(), index) })
		}
		group.Wait()
	} else {
		for index := range batch.Steps {
			step(t.Context(), index)
		}
	}
	require(t, json.NewEncoder(os.Stdout).Encode(outcomes))
}
