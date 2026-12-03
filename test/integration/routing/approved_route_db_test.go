//go:build integration

package routing_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/domain/routing"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	edgeInstall = "00000000-0000-4000-8000-000000000001"
	edgeOrg     = "00000000-0000-4000-8000-00000000000a"
	edgeUser    = "00000000-0000-4000-8000-0000000000a1"
	edgeProject = "00000000-0000-4000-8000-0000000000a2"
	edgeEnv     = "00000000-0000-4000-8000-0000000000a3"
	edgeServer  = "00000000-0000-4000-8000-0000000000a4"
	edgeTarget  = "00000000-0000-4000-8000-0000000000a5"
	edgeAgent   = "00000000-0000-4000-8000-0000000000a6"
	edgeApp     = "00000000-0000-4000-8000-0000000000a8"
	edgeService = "00000000-0000-4000-8000-0000000000e1"
	edgeGroup   = "00000000-0000-4000-8000-0000000000e2"
	edgeRoute   = "00000000-0000-4000-8000-0000000000e3"
	edgeHuman   = "00000000-0000-4000-8000-0000000000e4"
	edgeWorker  = "00000000-0000-4000-8000-0000000000e5"
	edgeKey     = "r5-work"
	nodeKey     = "r5-node"
)

type routeDatabase struct {
	t     *testing.T
	ctx   context.Context
	admin *pgxpool.Pool
	roles map[string]string
	api   *pgxpool.Pool
}

func openRouteDatabase(t *testing.T, keys routePKI, backend string) *routeDatabase {
	t.Helper()
	ctx, dsn := testkit.Postgres(t)
	db := &routeDatabase{t: t, ctx: ctx, roles: make(map[string]string)}
	db.admin = routePool(t, ctx, dsn, "")
	db.exec(db.admin, testkit.PostgresRoleSQL(t, "../../../db", db.admin.Config().ConnConfig.Database, true))
	for _, role := range []string{"migrator", "api", "worker", "gateway", "signer"} {
		password, login := rand.Text(), role+"_edge_login"
		db.exec(db.admin, fmt.Sprintf("CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s'; GRANT codename_%s TO %s WITH INHERIT FALSE, SET TRUE; GRANT CONNECT ON DATABASE %s TO %s;",
			login, password, role, login, pgx.Identifier{db.admin.Config().ConnConfig.Database}.Sanitize(), login))
		u, err := url.Parse(dsn)
		check(t, err)
		u.User = url.UserPassword(login, password)
		db.roles[role] = u.String()
	}
	migrate := routePool(t, ctx, db.roles["migrator"], "migrator")
	migrations, err := filepath.Glob("../../../db/migrations/[0-9]*.sql")
	check(t, err)
	for _, migration := range migrations {
		up, _, found := strings.Cut(routeRead(t, migration), "-- +goose Down")
		if !found {
			t.Fatalf("이관에서 goose Down 경계를 찾지 못했습니다: %s", migration)
		}
		for _, statement := range testkit.PostgresMigrationStatements(up) {
			db.exec(migrate, statement)
		}
	}
	check(t, queue.Migrate(ctx, migrate))
	acl := strings.Replace(routeRead(t, "../../../db/river-access.sql"), `:'INSTALLATION_ID'`, "'"+edgeInstall+"'", 1)
	db.exec(migrate, acl)
	seed := routeRead(t, "../postgres/testdata/seed.sql")
	before, remaining, _ := strings.Cut(seed, "\n\\set d32 ")
	_, after, _ := strings.Cut(remaining, "\n")
	db.exec(db.admin, before+"\n"+strings.ReplaceAll(after, ":d32", "decode(repeat('ab',32),'hex')"))
	db.api = routePool(t, ctx, db.roles["api"], "api")
	db.seedEdge(keys, backend)
	return db
}

func routePool(t *testing.T, ctx context.Context, dsn string, role string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	check(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = "codename,pg_catalog"
	if role != "" {
		cfg.ConnConfig.RuntimeParams["role"] = "codename_" + role
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	check(t, err)
	t.Cleanup(pool.Close)
	check(t, pool.Ping(ctx))
	return pool
}

func randomRouteID(t *testing.T) work.ID {
	t.Helper()
	value, err := (id.Random{}).New()
	check(t, err)
	return value
}

func routeID(value string) work.ID {
	id, err := work.ParseID(value)
	if err != nil {
		panic(err)
	}
	return id
}

func routeRead(t *testing.T, path string) string {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	check(t, err)
	defer func() { check(t, root.Close()) }()
	data, err := root.ReadFile(filepath.Base(path))
	check(t, err)
	return string(data)
}

func (db *routeDatabase) exec(pool *pgxpool.Pool, query string, args ...any) {
	db.t.Helper()
	_, err := pool.Exec(db.ctx, query, args...)
	check(db.t, err)
}

func (db *routeDatabase) seedEdge(keys routePKI, backend string) {
	t := db.t
	t.Helper()
	db.exec(db.admin, "UPDATE installations SET issuance_locked=false WHERE id=$1", edgeInstall)
	db.exec(db.admin, "UPDATE servers SET roles='{edge,workload}', private_address=$3 WHERE org_id=$1 AND id=$2", edgeOrg, edgeServer, backend)
	fingerprint := sha256.Sum256(keys.node.Leaf.PublicKey.(ed25519.PublicKey))
	db.exec(db.admin, "UPDATE agents SET approved_roles='{edge}', public_key_fingerprint=$3 WHERE org_id=$1 AND id=$2", edgeOrg, edgeAgent, fingerprint[:])
	db.exec(db.admin, "DELETE FROM agent_progress_checkpoints WHERE org_id=$1 AND agent_id=$2", edgeOrg, edgeAgent)
	db.exec(db.admin, `INSERT INTO services (org_id,project_id,environment_id,application_id,id,name,availability,spec)
		VALUES ($1,$2,$3,$4,$5,'web','singleton','{"ports":[{"name":"http","port":8080}]}')`, edgeOrg, edgeProject, edgeEnv, edgeApp, edgeService)
	db.exec(db.admin, `INSERT INTO placement_groups (org_id,id,name,runtime,edge_server_id) VALUES ($1,$2,'public-edge','docker',$3)`,
		edgeOrg, edgeGroup, edgeServer)
	db.exec(db.admin, `INSERT INTO placement_group_targets VALUES ($1,$2,$3,'docker')`, edgeOrg, edgeGroup, edgeTarget)
	db.exec(db.admin, `INSERT INTO placement_group_grants VALUES ($1,$2,$3,$4)`, edgeOrg, edgeProject, edgeEnv, edgeGroup)
	db.exec(db.admin, `INSERT INTO trust_keys VALUES ($1,$2,'work-signing',1,$3,now()-interval '1 minute',now()+interval '30 minutes',NULL)`,
		edgeInstall, edgeKey, keys.work.Public().(ed25519.PublicKey))
	db.exec(db.admin, `INSERT INTO agent_certificates (org_id,agent_id,serial,trust_generation,enrollment_generation,
		certificate_chain_der,issued_at,expires_at) VALUES ($1,$2,$3,1,1,$4,$5,$6)`,
		edgeOrg, edgeAgent, keys.node.Leaf.SerialNumber.Bytes(), bytes.Join(keys.node.Certificate, nil), keys.node.Leaf.NotBefore, keys.node.Leaf.NotAfter)
	db.exec(db.admin, `INSERT INTO human_sessions (id,user_id,session_mac,credential_generation,trust_generation,authenticated_at,recent_mfa_at,last_seen_at,expires_at)
		VALUES ($1,$2,sha256('route-fixture-session'),1,1,now(),now(),now(),now()+interval '30 minutes')`, edgeHuman, edgeUser)
}

func (db *routeDatabase) challenge(backend string) routing.DNSChallenge {
	t := db.t
	t.Helper()
	api, err := postgres.Open(db.ctx, db.roles["api"], postgres.API, 2)
	check(t, err)
	defer api.Close()
	subject, err := model.NewSubject(model.SubjectID(routeID(edgeUser)), model.SubjectHuman)
	check(t, err)
	scope, err := model.NewTenantScope(subject, work.ScopeEnvironment, model.ScopeRef{
		InstallationID: routeID(edgeInstall), OrganizationID: routeID(edgeOrg), ProjectID: routeID(edgeProject), EnvironmentID: routeID(edgeEnv),
	})
	check(t, err)
	spec := newChange(30, acmeHost, routing.DirectEdge, backend).spec
	spec.Installation, spec.Organization, spec.Environment, spec.Application = routeID(edgeInstall), routeID(edgeOrg), routeID(edgeEnv), routeID(edgeApp)
	spec.Target.TargetID, spec.Target.AgentID, spec.Resource.ID = routeID(edgeTarget), routeID(edgeAgent), routeID(edgeRoute)
	challenge, err := routing.ChallengeForRoute(db.ctx, api.RouteOwnership(scope), spec, time.Now())
	check(t, err)
	return challenge
}

type acceptedRoute struct {
	op, plan   work.ID
	generation int64
	digest     work.Digest
}

func (db *routeDatabase) applyRoute(generation int64, backend string, backendPort uint16, challenge routing.DNSChallenge, remove bool) acceptedRoute {
	t := db.t
	t.Helper()
	op := acceptedRoute{op: randomRouteID(t), plan: randomRouteID(t), generation: generation}
	raw := approvedRouteInput(t, generation, backend, backendPort, remove)
	op.digest = routePlanDigest(op.plan, raw)
	action := "planRouteSet"
	if remove {
		action = "planRouteDelete"
	}
	tx, err := db.api.Begin(db.ctx)
	check(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(db.ctx)) }()
	db.applyRouteOperation(tx, op, action, raw)
	switch {
	case generation == 1:
		db.insertRoute(tx, challenge)
	case remove:
		db.txExec(tx, `UPDATE routes SET route_generation=$3,pending_operation_id=$4,pending_change='delete'
			WHERE org_id=$1 AND id=$2`, edgeOrg, edgeRoute, generation, op.op)
	default:
		db.txExec(tx, "UPDATE routes SET route_generation=$3 WHERE org_id=$1 AND id=$2", edgeOrg, edgeRoute, generation)
	}
	db.enqueueAcceptedRoute(tx, op)
	check(t, tx.Commit(db.ctx))
	return op
}

func routePlanDigest(plan work.ID, raw []byte) work.Digest {
	return sha256.Sum256(append(plan[:], raw...))
}

func (db *routeDatabase) enqueueAcceptedRoute(tx pgx.Tx, op acceptedRoute) {
	outbox := randomRouteID(db.t)
	db.txExec(tx, `INSERT INTO outbox (org_id,id,operation_id,event_kind,dedup_key,payload,trust_generation)
		VALUES ($1,$2,$3,'operation.step',$4,'{"step_no":1}',1)`, edgeOrg, outbox, op.op, op.op.String()+"/1")
	db.txExec(tx, `INSERT INTO dispatch_organizations (org_id,installation_id,next_check_at) VALUES ($1,$2,clock_timestamp())
		ON CONFLICT (org_id) DO UPDATE SET next_check_at=excluded.next_check_at`, edgeOrg, edgeInstall)
}

func approvedRouteInput(t *testing.T, generation int64, backend string, port uint16, remove bool) []byte {
	t.Helper()
	if generation <= 0 || generation == math.MaxInt64 {
		t.Fatal("잘못된 픽스처 라우트 세대")
	}
	wire := canonicalRoutePath(t, backend, port, "edge", remove)
	raw, err := json.Marshal(map[string]ports.RouteExecutionInput{"routeExecution": {
		Generation: work.Generation(generation), CanonicalInput: wire,
	}})
	check(t, err)
	return raw
}

func canonicalRoutePath(t *testing.T, backend string, port uint16, profile string, remove bool) []byte {
	t.Helper()
	input := runtime.RouteWorkInput{Route: routeID(edgeRoute), Group: routeID(edgeGroup), Host: acmeHost, Profile: profile, Remove: remove}
	if !remove {
		address, err := netip.ParseAddr(backend)
		check(t, err)
		input.Backends = []runtime.RouteWorkBackend{{Server: routeID(edgeServer), Address: netip.AddrPortFrom(address, port)}}
	}
	wire, err := agentwire.EncodeRouteWork(input)
	check(t, err)
	return wire
}

func (db *routeDatabase) applyRouteOperation(tx pgx.Tx, op acceptedRoute, action string, raw []byte) {
	// Replace this approval fixture with planRouteSet/planRouteDelete and applyChangePlan once REST-E lands.
	db.txExec(tx, "SELECT set_config('app.org_id',$1,true),set_config('app.installation_id',$2,true)", edgeOrg, edgeInstall)
	db.txExec(tx, `INSERT INTO change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
		input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
		risk_level,impact,change_count,phase,expires_at)
		VALUES ($1,$2,$3,$4,$5,'human',$6,'route',$7,sha256(convert_to($8::jsonb::text,'UTF8')),sha256('[]'),$9,$8,'[]',$10,1,1,'sensitive','rolling',1,'Applied',now()+interval '5 minutes')`,
		edgeOrg, op.plan, edgeProject, edgeEnv, edgeUser, action, edgeRoute, raw, op.digest[:], op.generation-1)
	db.txExec(tx, `INSERT INTO operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,
		subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'route',$8,$9,'environment','managed',$10,1,1)`,
		edgeOrg, op.op, edgeProject, edgeEnv, op.plan, op.digest[:], edgeUser, edgeRoute, action, edgeHuman)
	db.txExec(tx, `INSERT INTO operation_authorizations (org_id,operation_id,policy_generation,subject_id,authorized_by,plan_digest,
		authority,principal_user_id,principal_session_id) VALUES ($1,$2,1,$3,$4,$5,'managed',$4,$6)`,
		edgeOrg, op.op, edgeRoute, edgeUser, op.digest[:], edgeHuman)
}

func (db *routeDatabase) insertRoute(tx pgx.Tx, challenge routing.DNSChallenge) {
	db.txExec(tx, `INSERT INTO routes (org_id,project_id,environment_id,application_id,service_id,id,host,port_name,
		exposure_mode,dns_mode,routing_mode,selected_group_id) VALUES ($1,$2,$3,$4,$5,$6,$7,'http','edge','manual','single',$8)`,
		edgeOrg, edgeProject, edgeEnv, edgeApp, edgeService, edgeRoute, acmeHost, edgeGroup)
	db.txExec(tx, `INSERT INTO host_reservations (host,installation_id,org_id,route_id,reservation_kind,reservation_generation)
		VALUES ($1,$2,$3,$4,'route',1)`, acmeHost, edgeInstall, edgeOrg, edgeRoute)
	db.txExec(tx, `INSERT INTO route_groups VALUES ($1,$2,$3,$4,$5)`, edgeOrg, edgeProject, edgeEnv, edgeRoute, edgeGroup)
	_, token := challenge.Record()
	count, err := tx.Exec(db.ctx, "DELETE FROM route_dns_challenges WHERE org_id=$1 AND host=$2 AND token=$3 AND expires_at>now()", edgeOrg, acmeHost, token)
	check(db.t, err)
	if count.RowsAffected() != 1 {
		db.t.Fatal("적용 거래에서 확인한 TXT 대기 토큰이 소비되지 않았습니다.")
	}
}

func (db *routeDatabase) txExec(tx pgx.Tx, query string, args ...any) {
	db.t.Helper()
	_, err := tx.Exec(db.ctx, query, args...)
	check(db.t, err)
}

func (db *routeDatabase) waitRoute(op acceptedRoute, want string, observed int64) {
	db.t.Helper()
	ctx, cancel := context.WithTimeout(db.ctx, 90*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var phase, tls string
	var seen int64
	for ctx.Err() == nil {
		err := db.admin.QueryRow(db.ctx, `SELECT o.phase,r.observed_generation::bigint,coalesce(r.tls_termination,'')
			FROM operations o JOIN routes r ON (o.org_id,o.subject_id)=(r.org_id,r.id) WHERE o.org_id=$1 AND o.id=$2`, edgeOrg, op.op).
			Scan(&phase, &seen, &tls)
		check(db.t, err)
		if phase == want && seen == observed && tls == "edge" {
			var audit int
			check(db.t, db.admin.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE org_id=$1 AND operation_id=$2 AND action='route.edge-result'", edgeOrg, op.op).Scan(&audit))
			if audit != 1 {
				db.t.Fatalf("작업 %s의 결과 감사 수=%d", op.op, audit)
			}
			return
		}
		if phase == "Held" || phase == "Failed" || phase == "Succeeded" {
			break
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	var jobs string
	_ = db.admin.QueryRow(db.ctx, "SELECT coalesce(json_agg(json_build_object('state',state,'errors',errors))::text,'[]') FROM codename_queue.river_job").Scan(&jobs)
	var steps, intents, signed, receipts, inbox int
	_ = db.admin.QueryRow(db.ctx, `SELECT (SELECT count(*) FROM operation_steps),(SELECT count(*) FROM step_signing_intents),
		(SELECT count(*) FROM signed_envelopes),(SELECT count(*) FROM work_receipts),(SELECT count(*) FROM receipt_inbox)`).Scan(
		&steps, &intents, &signed, &receipts, &inbox)
	db.t.Fatalf("라우트 작업=%s 단계=%s 관측=%d TLS=%s 기대=%s/%d 단계·서명 요청·서명·영수증·수신=%d/%d/%d/%d/%d River=%s",
		op.op, phase, seen, tls, want, observed, steps, intents, signed, receipts, inbox, jobs)
}

func (db *routeDatabase) waitDeleted(op acceptedRoute) {
	db.t.Helper()
	ctx, cancel := context.WithTimeout(db.ctx, 18*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var phase string
	var routes, reservations int
	for ctx.Err() == nil {
		check(db.t, db.admin.QueryRow(db.ctx, `SELECT o.phase,
			(SELECT count(*) FROM routes WHERE org_id=$1 AND id=$3),
			(SELECT count(*) FROM host_reservations WHERE org_id=$1 AND route_id=$3)
			FROM operations o WHERE o.org_id=$1 AND o.id=$2`, edgeOrg, op.op, edgeRoute).Scan(&phase, &routes, &reservations))
		if phase == "Succeeded" && routes == 0 && reservations == 0 {
			return
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	db.t.Fatalf("삭제 작업=%s 단계=%s 라우트=%d 예약=%d", op.op, phase, routes, reservations)
}

func (db *routeDatabase) verifyFinalizationReplay(op acceptedRoute) {
	t := db.t
	t.Helper()
	api, err := postgres.Open(db.ctx, db.roles["api"], postgres.API, 2)
	check(t, err)
	defer api.Close()
	ref := ports.RouteCompletion{Organization: routeID(edgeOrg), Operation: ports.OperationID(op.op),
		Route: routeID(edgeRoute), PlanDigest: op.digest, Generation: work.Generation(op.generation), Trust: 1}
	check(t, api.FinalizeRoute(db.ctx, routeID(edgeInstall), ref))
	ref.Generation++
	if err := api.FinalizeRoute(db.ctx, routeID(edgeInstall), ref); !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("다른 라우트 세대를 마무리했습니다: %v", err)
	}
	var count int
	check(t, db.admin.QueryRow(db.ctx, `SELECT count(*) FROM audit_events WHERE org_id=$1 AND operation_id=$2
		AND action='route.approved-finalized' AND subject_actor=$3`, edgeOrg, op.op, edgeUser).Scan(&count))
	if count != 1 {
		t.Fatalf("마무리 재호출 뒤 원 주체의 감사 수=%d", count)
	}
}

func (db *routeDatabase) waitForSpoolLog(directory string) {
	t := db.t
	t.Helper()
	ctx, cancel := context.WithTimeout(db.ctx, 25*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	db.appendSpoolLog(ctx, tick.C, directory)
	spoolDirectory, err := os.OpenRoot(directory)
	check(t, err)
	defer func() { _ = spoolDirectory.Close() }()
	for {
		var next, lines int64
		err := db.admin.QueryRow(ctx, `SELECT coalesce((SELECT next_offset FROM log_spool_offsets
			WHERE org_id=$1 AND agent_id=$2 AND spool_epoch=$3),0),
			(SELECT count(*) FROM logs WHERE org_id=$1 AND agent_id=$2 AND spool_epoch=$3 AND spool_offset=0
			AND safe_text='approved runtime stdout' AND application_id=$4 AND service_id=$5 AND stream_type='runtime')`,
			edgeOrg, edgeAgent, edgeLogEpoch, edgeApp, edgeService).Scan(&next, &lines)
		if err == nil && next == 1 && lines == 1 {
			// Acknowledging the line trims the persistent spool payload.
			data, err := spoolDirectory.ReadFile("spool")
			if err == nil && !strings.Contains(string(data), "approved runtime stdout") {
				t.Log("에이전트 스풀에서 서명된 grant로 전송하고 PostgreSQL 커밋 뒤 ACK를 받았습니다.")
				return
			}
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("로그 전송이 영속 커서와 로컬 ACK에 도달하지 못했습니다. offset=%d lines=%d err=%v", next, lines, err)
		}
	}
}

func (db *routeDatabase) appendSpoolLog(ctx context.Context, tick <-chan time.Time, directory string) {
	db.t.Helper()
	for {
		conn, err := egress.LabLocalConnection(ctx, filepath.Join(directory, "input.sock"))
		if err == nil {
			defer func() { check(db.t, conn.Close()) }()
			check(db.t, conn.SetDeadline(time.Now().Add(2*time.Second)))
			check(db.t, json.NewEncoder(conn).Encode([]map[string]any{{"At": time.Now(), "Text": "approved runtime stdout"}}))
			ack, err := io.ReadAll(io.LimitReader(conn, 4))
			check(db.t, err)
			if string(ack) != "ok\n" {
				db.t.Fatalf("로컬 스풀 수신 확인=%q", ack)
			}
			return
		}
		select {
		case <-tick:
		case <-ctx.Done():
			db.t.Fatalf("로컬 스풀 소켓 미응답: %v", err)
		}
	}
}
