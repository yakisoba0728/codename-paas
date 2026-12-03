//go:build integration && linux

package backup_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/operations"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recoveryCFAccount = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const recoveryCFToken = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func runRecoveredProvider(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn, workerDSN string, api *postgres.Store, fixture recoveryProviderFixture, tryExclude func(context.Context) error) {
	t.Helper()
	keys := seedRecoveryProviderCredential(t, ctx, admin, fixture)
	prepareRecoveryProviderQueue(t, ctx, admin, dsn, fixture)
	providerDB, err := pgx.Connect(ctx, dsn)
	must(t, err)
	t.Cleanup(func() { _ = providerDB.Close(ctx) })
	provider := &recoveryCloudflare{fixture: fixture, evidence: providerDB}
	intake := reportingProviderIntake{t: t, tryExclude: tryExclude, next: postgres.ProviderIntake{Store: api, Installation: installation, ActiveKey: keys.CheckIssuedKey}}
	worker, err := postgres.OpenWorker(ctx, workerDSN, installation, 2, time.Minute)
	must(t, err)
	_, err = worker.Acquire(ctx, fixture.step)
	requireError(t, err, postgres.ErrWritesLocked)
	if _, found, err := worker.RecoveryProviderWork(ctx, fixture.step); err != nil || !found {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			t.Fatalf("recovery provider authorization: %s (%s)", pg.Message, pg.Code)
		}
		t.Fatalf("recovery provider authorization found=%v error=%v", found, err)
	}
	worker.Close()
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- bootstrap.RunWorker(workerCtx, bootstrap.WorkerConfig{DatabaseDSN: workerDSN, Installation: installation,
			Principal: ports.SubjectID(fixture.step.HolderID), LeaseTTL: time.Minute, ScanInterval: 100 * time.Millisecond,
			RecoveryProviders: &bootstrap.RecoveryProviderRuntime{Keys: func() (*secrets.StorageKeyring, error) { return keys, nil }, Egress: provider}},
			bootstrap.WorkerDependencies{MaterialIntake: intake, Verifier: rejectRecoveryReceipt{}, Signer: rejectRecoverySigning{},
				Dispatch: func(ports.StepLeases, cpipc.StepSigner) ports.DispatchHandler {
					return func(context.Context, ports.DispatchNotice) error { return errcode.AGENT003 }
				}})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	waitForRecoveredProvider(t, ctx, admin, fixture)
}

func seedRecoveryProviderCredential(t *testing.T, ctx context.Context, admin *pgx.Conn, fixture recoveryProviderFixture) *secrets.StorageKeyring {
	t.Helper()
	master, private, err := secrets.GenerateMasterKey()
	must(t, err)
	defer private.Destroy()
	active := make(map[ports.SecretPurpose]string)
	wrapped := make(map[ports.SecretPurpose][]secrets.Ciphertext)
	for _, purpose := range []ports.SecretPurpose{"provider-cloudflare", "connector"} {
		recipient, cipher, err := secrets.GenerateStorageKey(master, purpose)
		must(t, err)
		active[purpose] = recipient
		wrapped[purpose] = []secrets.Ciphertext{cipher}
	}
	public, err := secrets.NewPublicKeyring(active)
	must(t, err)
	keys, err := public.Unlock(private, wrapped)
	must(t, err)
	var reference ports.SecretVersionRef
	must(t, admin.QueryRow(ctx, `SELECT v.secret_id,v.id,v.purpose FROM codename.provider_accounts a
		JOIN codename.secret_versions v ON (v.org_id,v.id)=(a.org_id,a.credential_version_id)
		WHERE a.org_id=$1 AND a.id=$2`, fixture.step.OrganizationID, fixture.account).
		Scan(&reference.SecretID, &reference.VersionID, &reference.Purpose))
	plain := secretvalue.New([]byte("local-provider-fixture"))
	defer plain.Destroy()
	mac := secretvalue.New(make([]byte, 32))
	defer mac.Destroy()
	payload, err := secrets.SealApprovedVersionStage(public, mac, ports.SecretStageIntent{Version: reference,
		Plan: model.ChangePlan{ID: model.PlanID(work.ID{33}), Scope: model.ScopeRef{InstallationID: installation,
			OrganizationID: fixture.step.OrganizationID}}, Stage: ports.StagedValueRef(work.ID{34})}, plain)
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.secret_payloads(org_id,version_id,purpose,key_id,ciphertext)
		VALUES($1,$2,$3,$4,$5)`, fixture.step.OrganizationID, reference.VersionID, reference.Purpose, payload.Payload.KeyID, payload.Payload.Data)
	must(t, err)
	_, err = admin.Exec(ctx, `UPDATE codename.provider_accounts SET provider_account_id=$3 WHERE org_id=$1 AND id=$2`,
		fixture.step.OrganizationID, fixture.account, recoveryCFAccount)
	must(t, err)
	return keys
}

func prepareRecoveryProviderQueue(t *testing.T, ctx context.Context, admin *pgx.Conn, dsn string, fixture recoveryProviderFixture) {
	t.Helper()
	migrator, err := pgxpool.ParseConfig(dsn)
	must(t, err)
	migrator.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	pool, err := pgxpool.NewWithConfig(ctx, migrator)
	must(t, err)
	defer pool.Close()
	_, err = pool.Exec(ctx, "DROP TABLE codename_queue.fixture_history")
	must(t, err)
	must(t, queue.Migrate(ctx, pool))
	access, err := os.ReadFile("../../../db/river-access.sql")
	must(t, err)
	_, err = pool.Exec(ctx, strings.ReplaceAll(string(access), `:'INSTALLATION_ID'`, "'"+installation.String()+"'"))
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.outbox(org_id,id,operation_id,event_kind,dedup_key,payload,trust_generation)
		VALUES ($1,$2,$3,'operation.step',$3::uuid::text||'/1','{"step_no":1}',3)`, fixture.step.OrganizationID, work.ID{39}, work.ID(fixture.step.OperationID))
	must(t, err)
	_, err = admin.Exec(ctx, `INSERT INTO codename.dispatch_organizations(org_id,installation_id,next_check_at)
		VALUES ($1,$2,clock_timestamp())`, fixture.step.OrganizationID, installation)
	must(t, err)
}

func waitForRecoveredProvider(t *testing.T, ctx context.Context, admin *pgx.Conn, fixture recoveryProviderFixture) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		var phase string
		var active, sealed bool
		err := admin.QueryRow(bounded, `SELECT o.phase,a.active,EXISTS (SELECT FROM codename.secret_payloads p
			WHERE p.org_id=o.org_id AND p.version_id=$4 AND p.purpose='connector')
			FROM codename.operations o JOIN codename.provider_accounts a ON a.org_id=o.org_id
			WHERE o.org_id=$1 AND o.id=$2 AND a.id=$3`, fixture.step.OrganizationID, work.ID(fixture.step.OperationID), fixture.account,
			fixture.version.VersionID).Scan(&phase, &active, &sealed)
		if err == nil && phase == "Succeeded" && active && sealed {
			t.Log("River worker rotated the recovered provider credential and API accepted the approved ciphertext")
			return
		}
		select {
		case <-ticker.C:
		case <-bounded.Done():
			var failures string
			_ = admin.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_object('state',state,'errors',errors))::text,'[]')
				FROM codename_queue.river_job WHERE args->>'operation_id'=$1`, work.ID(fixture.step.OperationID).String()).Scan(&failures)
			t.Fatalf("recovery provider phase=%q active=%v sealed=%v error=%v river=%s", phase, active, sealed, err, failures)
		}
	}
}

type rejectRecoverySigning struct{}

func (rejectRecoverySigning) SignApprovedStep(context.Context, ports.ApprovedStepRef) (ports.SignedEnvelope, error) {
	return ports.SignedEnvelope{}, errcode.AGENT003
}

type rejectRecoveryReceipt struct{}

func (rejectRecoveryReceipt) VerifyReceipt(context.Context, ports.ID, []byte) (operations.VerifiedReceipt, error) {
	return operations.VerifiedReceipt{}, errcode.AGENT003
}

type recoveryCloudflare struct {
	fixture  recoveryProviderFixture
	evidence *pgx.Conn
	secret   string
}

func (m *recoveryCloudflare) Do(ctx context.Context, _ ports.ApprovedDestination, request ports.BoundedRequest) (ports.BoundedResponse, error) {
	target, err := url.Parse(request.URL)
	if err != nil || target.Host != "api.cloudflare.com" || !strings.HasPrefix(target.Path, "/client/v4/accounts/"+recoveryCFAccount+"/") {
		return ports.BoundedResponse{}, errcode.PROVIDER001
	}
	path := strings.TrimPrefix(target.Path, "/client/v4/accounts/"+recoveryCFAccount)
	remote := m.fixture.tunnel.String()
	name := "codename-" + installation.String() + "-" + m.fixture.group.String()
	tunnel := map[string]any{"id": remote, "account_tag": recoveryCFAccount, "name": name, "config_src": "cloudflare"}
	var result any
	switch {
	case path == "/tokens/verify":
		result = map[string]any{"id": recoveryCFToken, "status": "active"}
	case path == "/tokens/"+recoveryCFToken:
		result = map[string]any{"id": recoveryCFToken, "status": "active", "policies": []any{map[string]any{
			"effect": "allow", "resources": map[string]string{"com.cloudflare.api.account." + recoveryCFAccount: "*"},
			"permission_groups": []any{map[string]string{"name": "Cloudflare Tunnel Write"}},
		}}}
	case path == "/cfd_tunnel":
		result = []any{tunnel}
	case path == "/cfd_tunnel/"+remote:
		if request.Method == "PATCH" {
			var started bool
			err := m.evidence.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.domain_events
				WHERE org_id=$1 AND event_type='example.codename.provider-material.attempt-started'
				AND payload->>'version'=$2 AND payload->>'trustGeneration'='3')`, m.fixture.step.OrganizationID,
				m.fixture.version.VersionID.String()).Scan(&started)
			if err != nil || !started {
				return ports.BoundedResponse{}, errors.Join(errors.New("provider attempt was not committed before the remote call"), err)
			}
			var input struct {
				Secret string `json:"tunnel_secret"`
			}
			if err := json.Unmarshal(request.Body, &input); err != nil || input.Secret == "" {
				return ports.BoundedResponse{}, errcode.PROVIDER001
			}
			m.secret = input.Secret
		}
		result = tunnel
	case path == "/cfd_tunnel/"+remote+"/token" && m.secret != "":
		claims, err := json.Marshal(map[string]string{"a": recoveryCFAccount, "t": remote, "s": m.secret})
		if err != nil {
			return ports.BoundedResponse{}, err
		}
		result = base64.StdEncoding.EncodeToString(claims)
	default:
		return ports.BoundedResponse{}, fmt.Errorf("unexpected Cloudflare recovery path %q", path)
	}
	body, err := json.Marshal(map[string]any{"success": true, "result": result})
	return ports.BoundedResponse{Status: 200, Body: body}, err
}

type reportingProviderIntake struct {
	t          *testing.T
	next       postgres.ProviderIntake
	tryExclude func(context.Context) error
}

func (r reportingProviderIntake) AcceptIssued(ctx context.Context, step ports.ApprovedStepRef, material ports.SealedProviderMaterial) (ports.SecretVersionRef, error) {
	if err := r.tryExclude(ctx); !errors.Is(err, recovery.ErrRestore) {
		r.t.Errorf("provider exclusion was not refused between the remote response and ciphertext acceptance: %v", err)
		return ports.SecretVersionRef{}, recovery.ErrRestore
	}
	version, err := r.next.AcceptIssued(ctx, step, material)
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		r.t.Logf("provider ciphertext intake: %s (%s)", pg.Message, pg.Code)
	} else if err != nil {
		r.t.Logf("provider ciphertext intake: %v", err)
	}
	if err == nil {
		replayed, replayErr := r.next.AcceptIssued(ctx, step, material)
		if replayErr != nil || replayed != version {
			r.t.Errorf("retry after lost ciphertext acceptance response: version=%+v error=%v", replayed, replayErr)
			return ports.SecretVersionRef{}, recovery.ErrRestore
		}
	}
	return version, err
}
