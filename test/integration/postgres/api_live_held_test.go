//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	clientbootstrap "github.com/codename-dev/codename/internal/client/bootstrap"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/jackc/pgx/v5"
)

type heldIssuer func(context.Context, bootstrap.ApprovedDeploymentStep) error

func (fn heldIssuer) IssueDeploymentStep(ctx context.Context, approved bootstrap.ApprovedDeploymentStep) error {
	return fn(ctx, approved)
}

func (f *apiFixture) checkPersistedHeldResolution(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, scope model.TenantScope, session ports.HumanSession, clock *testClock, app, revision work.ID, application, token string) {
	t.Helper()
	var deployment server.ChangePlan
	f.callHeaders(t, false, "POST", application+"/releases/plan", token,
		map[string]any{"baseGeneration": 3, "revisionRef": revision.String()}, map[string]string{"Idempotency-Key": rand.Text()}, 201, &deployment)
	var original server.Operation
	f.callHeaders(t, false, "POST", "/api/v1/change-plans/"+work.ID(deployment.Metadata.Uid).String()+"/apply", token,
		map[string]string{}, applyTag(deployment), 202, &original)
	originalID := model.OperationID(original.Metadata.Uid)
	ref := scope.Ref()
	_, err := admin.Exec(f.ctx, "UPDATE codename.services SET availability='stateful' WHERE org_id=$1 AND application_id=$2", f.org.String(), app.String())
	require(t, err)
	worker, err := postgres.OpenWorker(f.ctx, f.workerDSN, ref.InstallationID, 4, time.Second)
	require(t, err)
	defer worker.Close()
	system, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	var executed int
	dispatch := bootstrap.DeploymentDispatch(worker, system, func(_ context.Context, notice ports.DispatchNotice) (*bootstrap.DeploymentEffect, error) {
		return &bootstrap.DeploymentEffect{Scope: ref, Stage: deploy.Shift, Retry: notice.OperationID != originalID, Digest: work.Digest{55},
			Evaluate: func(ctx context.Context, _ ports.TenantTx, approved deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error) {
				var stateful bool
				err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.services WHERE org_id=$1 AND application_id=$2 AND availability='stateful')`,
					ref.OrganizationID.String(), app.String()).Scan(&stateful)
				current := approved.Step
				current.MayLoseData = stateful
				return current, deploy.Vector{}, deploy.Vector{}, err
			},
		}, nil
	}, heldIssuer(func(ctx context.Context, approved bootstrap.ApprovedDeploymentStep) error {
		executed++
		step := approved.Reference
		deadline, bounded := ctx.Deadline()
		if approved.Stage != deploy.Shift || approved.Scope != ref || step.Key.OperationID == originalID ||
			!bounded || deadline.After(step.Fence.ExpiresAt) {
			t.Fatalf("issuer received an unapproved or unbounded deployment step: %+v", approved)
		}
		return worker.Complete(ctx, step.Fence, ports.StepReceipt{WorkDigest: step.Fence.WorkDigest,
			Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}})
	}), nil)
	notice := func(op model.OperationID) ports.DispatchNotice {
		return ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ref.OrganizationID}, OperationID: op, Step: 1, TrustGeneration: 1}
	}
	require(t, dispatch(f.ctx, notice(originalID)))
	if executed != 0 {
		t.Fatal("a deployment effect went ahead before its increased risk was reviewed")
	}
	operationPath := "/api/v1/operations/" + work.ID(originalID).String()
	var held server.Operation
	f.call(t, false, "GET", operationPath, token, nil, 200, &held)
	if held.Status == nil || held.Status.Reason == nil || *held.Status.Reason != server.OperationStatusReasonRiskEscalated || held.Status.Problem == nil {
		t.Fatal("worker hold was not visible through the API")
	}
	var created json.RawMessage
	f.callHeaders(t, false, "POST", operationPath+"/resolve-held/plan", token,
		map[string]any{"baseGeneration": 1, "resolution": "retry", "reason": "reviewed stateful change"},
		map[string]string{"Idempotency-Key": rand.Text()}, 201, &created)
	var resolution server.ChangePlan
	require(t, json.Unmarshal(created, &resolution))
	if resolution.Status == nil || resolution.Status.Risk != server.RiskDestructive {
		t.Fatal("retry did not carry the worker's higher risk")
	}
	planID := model.PlanID(resolution.Metadata.Uid)
	if planID == (model.PlanID{}) || resolution.Status.Digest == "" {
		t.Fatal("retry plan did not publish its ID and digest")
	}
	f.checkHeldPlanReview(t, token, work.ID(planID), created)
	planPath := "/api/v1/change-plans/" + work.ID(planID).String() + "/apply"
	headers := applyTag(resolution)
	f.callHeaders(t, false, "POST", planPath, token, map[string]string{}, headers, 403, nil)
	proof := f.proveHeldResolution(t, ctx, backend, auth, scope, session, clock, planID)
	defer proof.Destroy()
	retry := f.applyHeldWithCLI(t, token, work.ID(originalID), resolution, proof)
	retryNotice := notice(model.OperationID(retry.Metadata.Uid))
	for _, availability := range []string{"replicated", "stateful"} {
		_, err := admin.Exec(f.ctx, "UPDATE codename.services SET availability=$1 WHERE org_id=$2 AND application_id=$3", availability, f.org.String(), app.String())
		require(t, err)
		if availability == "replicated" {
			expectCode(t, dispatch(ctx, retryNotice), errcode.PLAN003)
			if executed != 0 {
				t.Fatal("changed effect ran with the original risk review")
			}
			var expiry time.Time
			require(t, admin.QueryRow(ctx, "SELECT lease_expires_at FROM codename.operation_steps WHERE org_id=$1 AND operation_id=$2 AND step_no=1",
				f.org.String(), work.ID(retry.Metadata.Uid).String()).Scan(&expiry))
			if delay := time.Until(expiry) + 20*time.Millisecond; delay > 0 {
				time.Sleep(delay)
			}
		}
	}
	require(t, dispatch(ctx, retryNotice))
	if err := dispatch(ctx, retryNotice); !errors.Is(err, postgres.ErrAlreadyDone) {
		t.Fatalf("completed retry delivery = %v", err)
	}
	if executed != 1 {
		t.Fatalf("approved retry reached the effect %d times", executed)
	}
	finishFixtureRelease(t, f.ctx, admin, ref.OrganizationID, work.ID(retry.Metadata.Uid), model.OperationSucceeded)
	t.Log("worker, REST and CLI: persisted risk escalation, untrusted plan output, destructive MFA, stale effect rejection and one approved retry verified")
}

func (f *apiFixture) checkHeldPlanReview(t *testing.T, token string, planID work.ID, created json.RawMessage) {
	t.Helper()
	var body struct {
		Status struct {
			Diff json.RawMessage `json:"diff"`
		} `json:"status"`
	}
	require(t, json.Unmarshal(created, &body))
	const wantDiff = `[{"path":"/step-risk","change":"replace",
		"before":{"text":"change","source":"deployment-review","untrusted":true,"truncated":false},
		"after":{"text":"destructive","source":"deployment-review","untrusted":true,"truncated":false}},
		{"path":"/held-evidence","change":"add",
		"after":{"text":"미결 서명 의도 없음. 다시 평가한 위험 등급의 인가와 적용 MFA가 필요합니다.","source":"deployment-review","untrusted":true,"truncated":false}}]`
	if got := decodeJSON(t, body.Status.Diff); !reflect.DeepEqual(got, decodeJSON(t, []byte(wantDiff))) {
		t.Fatalf("held plan risk diff = %v, want %s", got, wantDiff)
	}
	want := decodeJSON(t, created)
	var read json.RawMessage
	f.call(t, false, "GET", "/api/v1/change-plans/"+planID.String(), token, nil, 200, &read)
	if !reflect.DeepEqual(decodeJSON(t, read), want) {
		t.Fatal("REST plan show did not return the created plan body")
	}

	target, err := url.Parse(f.origin)
	require(t, err)
	proxy := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(request *httputil.ProxyRequest) {
		request.SetURL(target)
	}})
	defer proxy.Close()
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	require(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: proxy.Certificate().Raw}), 0o600))
	var stdout, stderr bytes.Buffer
	env := map[string]string{"CODENAME_SERVER": proxy.URL, "CODENAME_TOKEN": token, "CODENAME_CA_FILE": caFile}
	options := clientbootstrap.Options{
		ConfigDir: dir, Stdout: &stdout, Stderr: &stderr,
		Getenv: func(name string) string { return env[name] },
	}
	if code := clientbootstrap.Run(f.ctx, []string{"plan", "show", planID.String(), "-o", "json"}, options); code != 0 {
		var problem struct{ Code string }
		_ = json.Unmarshal(stdout.Bytes(), &problem)
		t.Fatalf("CLI plan show exited with %d (%s): %s", code, problem.Code, stderr.String())
	}
	if !json.Valid(stdout.Bytes()) || !reflect.DeepEqual(decodeJSON(t, stdout.Bytes()), want) {
		t.Fatal("CLI plan show did not return the REST plan body")
	}
}

func (f *apiFixture) applyHeldWithCLI(t *testing.T, token string, original work.ID, resolution server.ChangePlan, proof ports.StepUpToken) server.Operation {
	t.Helper()
	if resolution.Status == nil || resolution.Status.SubjectName == nil || *resolution.Status.SubjectName != original.String() {
		t.Fatal("destructive resolution did not publish the reviewed operation name")
	}
	var stdout, stderr bytes.Buffer
	var input string
	require(t, proof.Reveal(func(raw []byte) error { input = strings.TrimPrefix(string(raw), "cdn_step_"); return nil }))
	const fixtureOrigin = "https://management.example.test"
	options := cli.Options{
		Stdin: strings.NewReader(input), Stdout: &stdout, Stderr: &stderr,
		Getenv: func(name string) string {
			return map[string]string{"CODENAME_SERVER": fixtureOrigin, "CODENAME_TOKEN": token}[name]
		},
		NewClient: func(_ context.Context, connection cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(f.origin, client.WithHTTPClient(f.management), client.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
				return connection.Credential.Reveal(func(raw []byte) error {
					request.Header.Set("Authorization", "Bearer "+string(raw))
					return nil
				})
			}))
		},
	}
	args := []string{"plan", "apply", work.ID(resolution.Metadata.Uid).String(),
		"--if-match", applyTag(resolution)["If-Match"], "--confirm", *resolution.Status.SubjectName, "--step-up-stdin", "--no-wait", "-o", "json"}
	if code := cli.Run(f.ctx, args, options); code != 0 {
		t.Fatalf("CLI applied held plan with exit %d: %s", code, stderr.String())
	}
	var retry server.Operation
	require(t, json.Unmarshal(stdout.Bytes(), &retry))
	return retry
}

func applyTag(plan server.ChangePlan) map[string]string {
	return map[string]string{"If-Match": `"` + string(plan.Status.Digest) + `"`, "Idempotency-Key": rand.Text()}
}

func (f *apiFixture) proveHeldResolution(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service,
	scope model.TenantScope, session ports.HumanSession, clock *testClock, id model.PlanID) ports.StepUpToken {
	t.Helper()
	return f.proveHeldResolutionApply(t, ctx, backend, auth, scope, session, clock, id, work.ID{}, f.step+14)
}

func (f *apiFixture) proveHeldResolutionApply(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service,
	scope model.TenantScope, session ports.HumanSession, clock *testClock, id model.PlanID, approval work.ID, step int64) ports.StepUpToken {
	t.Helper()
	var intent ports.ActionIntent
	store := postgres.NewPlanStore(backend, nil)
	require(t, backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		plan, err := tx.Plans().GetForApply(ctx, id)
		if err != nil {
			return err
		}
		rows, err := store.InTenant(tx)
		if err != nil {
			return err
		}
		metadata, err := rows.Metadata(ctx, id)
		if err != nil {
			return err
		}
		intent, err = plans.ApplyIntent(plan, metadata, approval)
		return err
	}))
	clock.now = time.Unix(step*30, 0)
	return f.proveIntent(t, ctx, auth, session, intent, step)
}
