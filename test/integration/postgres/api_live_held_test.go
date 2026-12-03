//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/client/cli"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/jackc/pgx/v5"
)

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
	worker, err := postgres.OpenWorker(f.ctx, f.workerDSN, ref.InstallationID, 4, postgres.DefaultLeaseTTL)
	require(t, err)
	defer worker.Close()
	system, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	var executed int
	dispatch := bootstrap.DeploymentDispatch(worker, system, nil, func(_ context.Context, notice ports.DispatchNotice, _ cpipc.StepSigner) (*bootstrap.DeploymentEffect, error) {
		return &bootstrap.DeploymentEffect{Scope: ref, Stage: deploy.Shift, Retry: notice.OperationID != originalID, Digest: work.Digest{55},
			Evaluate: func(ctx context.Context, _ ports.TenantTx, approved deploy.RatedStep) (deploy.Step, deploy.Vector, deploy.Vector, error) {
				var stateful bool
				err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.services WHERE org_id=$1 AND application_id=$2 AND availability='stateful')`,
					ref.OrganizationID.String(), app.String()).Scan(&stateful)
				current := approved.Step
				current.MayLoseData = stateful
				return current, deploy.Vector{}, deploy.Vector{}, err
			},
			Execute: func(ctx context.Context, step ports.ApprovedStepRef) error {
				executed++
				return worker.Complete(ctx, step.Fence, ports.StepReceipt{WorkDigest: step.Fence.WorkDigest,
					Result: runtime.Receipt{Outcome: runtime.OutcomeObserved}})
			},
		}, nil
	}, nil)
	notice := func(op model.OperationID) ports.DispatchNotice {
		return ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ref.OrganizationID}, OperationID: op, Step: 1, TrustGeneration: 1}
	}
	require(t, dispatch(ctx, notice(originalID)))
	if executed != 0 {
		t.Fatal("a deployment effect went ahead before its increased risk was reviewed")
	}
	operationPath := "/api/v1/operations/" + work.ID(originalID).String()
	var held server.Operation
	f.call(t, false, "GET", operationPath, token, nil, 200, &held)
	if held.Status == nil || held.Status.Reason == nil || *held.Status.Reason != server.RiskEscalated || held.Status.Problem == nil {
		t.Fatal("worker hold was not visible through the API")
	}
	var resolution server.ChangePlan
	f.callHeaders(t, false, "POST", operationPath+"/resolve-held/plan", token,
		map[string]any{"baseGeneration": 1, "resolution": "retry", "reason": "reviewed stateful change"},
		map[string]string{"Idempotency-Key": rand.Text()}, 201, &resolution)
	if resolution.Status == nil || resolution.Status.Risk != server.RiskDestructive {
		t.Fatal("retry did not carry the worker's higher risk")
	}
	planID := model.PlanID(resolution.Metadata.Uid)
	planPath := "/api/v1/change-plans/" + work.ID(planID).String() + "/apply"
	headers := applyTag(resolution)
	f.callHeaders(t, false, "POST", planPath, token, map[string]string{}, headers, 403, nil)
	proof := f.proveHeldResolution(t, ctx, backend, auth, scope, session, clock, planID)
	defer proof.Destroy()
	retry := f.applyHeldWithCLI(t, token, work.ID(originalID), resolution, proof)
	require(t, dispatch(ctx, notice(model.OperationID(retry.Metadata.Uid))))
	if executed != 1 {
		t.Fatalf("approved retry reached the effect %d times", executed)
	}
	t.Log("worker and API: persisted risk escalation, destructive MFA proof and one approved retry effect verified")
}

func (f *apiFixture) applyHeldWithCLI(t *testing.T, token string, original work.ID, resolution server.ChangePlan, proof ports.StepUpToken) server.Operation {
	t.Helper()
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
		"--if-match", applyTag(resolution)["If-Match"], "--confirm", original.String(), "--step-up-stdin", "--no-wait", "-o", "json"}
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
		intent, err = plans.ApplyIntent(plan, metadata, work.ID{})
		return err
	}))
	clock.now = time.Unix((f.step+14)*30, 0)
	return f.proveIntent(t, ctx, auth, session, intent, f.step+14)
}
