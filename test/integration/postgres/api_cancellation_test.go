//go:build integration

package postgres_test

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func (h *hierarchyFixture) runningCancellation(t *testing.T) {
	worker, err := postgres.OpenWorker(h.ctx, h.workerDSN, h.ref.InstallationID, 3, 30*time.Second)
	require(t, err)
	defer worker.Close()
	for _, started := range []bool{false, true} {
		id := h.seedCancellableOperation(t)
		path := "/api/v1/operations/" + id.String()
		var fence ports.LeaseFence
		if started {
			key := ports.StepKey{OrganizationID: h.orgID(), OperationID: model.OperationID(id), Step: 1,
				HolderID: newFixtureID(t), TrustGeneration: 1}
			digest := sha256.Sum256([]byte("immutable cancellation fixture"))
			require(t, worker.EnsureStep(h.ctx, key, digest, work.ID{}, work.ID{}))
			fence, err = worker.Acquire(h.ctx, key)
			require(t, err)
		}
		plan := h.plan(t, path+"/cancel/plan", h.token, server.BaseGeneration{BaseGeneration: 1}, 201)
		h.apply(t, plan, h.token, "", nil, 202)
		h.assertOperationPhase(t, path, "Cancelling")
		if started {
			expectCode(t, worker.CheckRunningOperation(h.ctx, fence.Key), errcode.WORK003)
			_, err := worker.Renew(h.ctx, fence)
			expectCode(t, err, errcode.WORK003)
			require(t, worker.HoldUnacknowledged(h.ctx, h.orgID()))
			h.assertOperationPhase(t, path, "Cancelling")
			require(t, worker.Complete(h.ctx, fence, ports.StepReceipt{
				WorkDigest: fence.WorkDigest, Result: runtime.Receipt{Outcome: runtime.OutcomeObserved},
			}))
			require(t, worker.HoldUnacknowledged(h.ctx, h.orgID()))
			h.assertOperationPhase(t, path, "PartiallyApplied")
			var finished bool
			require(t, h.admin.QueryRow(h.ctx, "SELECT finished_at IS NOT NULL FROM codename.operations WHERE id=$1", id).Scan(&finished))
			if !finished {
				t.Fatal("partial cancellation did not set finished_at")
			}
		} else {
			require(t, worker.HoldUnacknowledged(h.ctx, h.orgID()))
			h.assertOperationPhase(t, path, "Cancelled")
		}
	}
	id := h.seedCancellableOperation(t)
	_, err = h.admin.Exec(h.ctx, "UPDATE codename.operations SET phase='Held',reason='result-unknown' WHERE id=$1", id)
	require(t, err)
	var problem server.Problem
	h.callHeaders(t, false, "POST", "/api/v1/operations/"+id.String()+"/cancel/plan", h.token,
		server.BaseGeneration{BaseGeneration: 1}, map[string]string{"Idempotency-Key": rand.Text()}, 409, &problem)
	if !strings.Contains(problem.Detail, "codename operation resolve-held") {
		t.Fatalf("held cancellation detail = %q", problem.Detail)
	}

}

func (h *hierarchyFixture) assertOperationPhase(t *testing.T, path string, phase server.OperationPhase) server.Operation {
	t.Helper()
	var operation server.Operation
	h.call(t, false, "GET", path, h.token, nil, 200, &operation)
	if operation.Status == nil || operation.Status.Phase != phase {
		t.Fatalf("operation phase = %v, want %s", operation.Status, phase)
	}
	return operation
}

func (h *hierarchyFixture) seedCancellableOperation(t *testing.T) work.ID {
	t.Helper()
	plan, operation := newFixtureID(t), newFixtureID(t)
	_, err := h.admin.Exec(h.ctx, `INSERT INTO codename.change_plans
(org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,
 base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,'human','planProjectCreate','Organization',$1,sha256('cancel'),sha256('cancel'),sha256('cancel'),'{}','[]',0,1,1,'change','instant',1,'Applied',clock_timestamp()+interval '1 hour')`,
		h.orgID(), plan, h.subject)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, `INSERT INTO codename.operations
(org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase)
VALUES ($1,$2,$3,sha256('cancel'),$4,'Organization',$1,'planProjectCreate','organization','managed',$5,1,1,'Resolve')`,
		h.orgID(), operation, plan, h.subject, h.session.ID)
	require(t, err)
	_, err = h.admin.Exec(h.ctx, "INSERT INTO codename.operation_index (id,org_id) VALUES($1,$2)", operation, h.orgID())
	require(t, err)
	return operation
}
