package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestCheckpointGenerationChangesClearJournalProof(t *testing.T) {
	ctx, signer := openFixture(t, Signer)
	org := scopeA.Ref().OrganizationID
	agent := workID("00000000-0000-4000-8000-0000000000a6")
	writes := map[string]func(*AgentTx, AgentCheckpointRow) error{
		"gateway": func(ledger *AgentTx, old AgentCheckpointRow) error {
			gateway := GatewaySessionTx{tx: ledger.tx, node: GatewayNode{
				Peer: ports.PeerIdentity{OrganizationID: org, AgentID: agent}, Enrollment: 2, Generation: 1,
			}}
			return gateway.Confirm(ctx, old.Session, old.Instance, 1, false)
		},
		"authority": func(ledger *AgentTx, old AgentCheckpointRow) error {
			return ledger.SaveCheckpoint(ctx, AgentIdentityRow{Enrollment: 2, Trust: 1}, old)
		},
		"return": func(ledger *AgentTx, _ AgentCheckpointRow) error {
			return ledger.carryReturnCheckpoint(ctx, AgentIdentityRow{Enrollment: 1, Trust: 1}, CompleteReplacement{Enrollment: 2, Now: time.Now()})
		},
	}
	for name, write := range writes {
		t.Run(name, func(t *testing.T) { assertCheckpointProofReset(t, ctx, signer, org, agent, write) })
	}
}

func assertCheckpointProofReset(t *testing.T, ctx context.Context, signer *Store, org, agent work.ID,
	write func(*AgentTx, AgentCheckpointRow) error) {
	t.Helper()
	rollback := errors.New("restore fixture identity")
	err := signer.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sqlgen.New(tx).SetTenantScope(ctx, sqlgen.SetTenantScopeParams{OrgID: postgresID(org)}); err != nil {
			return err
		}
		ledger := &AgentTx{tx: tx, scope: AgentScope{Org: org, Agent: agent}}
		old, err := ledger.Checkpoint(ctx, AgentIdentityRow{Trust: 1, Enrollment: 1})
		if err != nil {
			return err
		}
		if old.Session == (work.ID{}) || old.Instance == (work.ID{}) {
			t.Fatal("fixture has no active journal")
		}
		inactive := old.Session
		inactive[15] ^= 1
		wantError(t, ledger.RecordJournalProof(ctx, inactive, 1, 1, old.Counter), errcode.AGENT003)
		if err := ledger.RecordJournalProof(ctx, old.Session, 1, 1, old.Counter); err != nil {
			return err
		}
		if err := write(ledger, old); err != nil {
			return err
		}
		var cleared bool
		err = tx.QueryRow(ctx, `SELECT enrollment_generation=2 AND journal_proven_counter IS NULL AND journal_proven_at IS NULL
FROM agent_progress_checkpoints WHERE (org_id,agent_id)=($1,$2)`, org, agent).Scan(&cleared)
		if err != nil {
			return err
		}
		if !cleared {
			t.Fatal("generation change retained the journal proof")
		}
		return rollback
	})
	wantError(t, err, rollback)
}

func TestHeldIntentQuiescenceBoundaries(t *testing.T) {
	for i, tc := range []struct {
		role, action string
		quiet        time.Duration
	}{
		{"workload", "EnsureRevision", 35 * time.Second},
		{"builder", "RunBuild", 20*time.Minute + 5*time.Second},
	} {
		t.Run(tc.action, func(t *testing.T) {
			ctx, worker := openWorkFixture(t)
			_, api := openFixture(t, API)
			_, signer := openFixture(t, Signer)
			for j, delta := range []time.Duration{-2 * time.Second, 2 * time.Second} {
				n := createOperationFixture(t, ctx, api, byte(180+i*2+j), false, false)
				insertFixtureStep(t, ctx, worker, n, true)
				fence, err := worker.Acquire(ctx, fixtureStepKey(n))
				requireOK(t, err)
				var now time.Time
				requireOK(t, worker.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now))
				deadline := now.Add(-delta)
				signFixtureStepAction(t, ctx, worker, fence, deadline.Add(-tc.quiet-30*time.Second), tc.role, tc.action)
				setHeldFixtureJournalProof(t, ctx, deadline.Add(-tc.quiet+6*time.Second))
				for _, store := range []*Store{api, signer} {
					assertHeldQuiescence(t, ctx, store, fence.Key, deadline, delta > 0)
				}
			}
		})
	}
}

func assertHeldQuiescence(t *testing.T, ctx context.Context, store *Store, key ports.StepKey, deadline time.Time, wantQuiet bool) {
	t.Helper()
	requireOK(t, withHeldEvidenceFixture(ctx, store, key, func(tx pgx.Tx) error {
		var before, after time.Time
		requireOK(t, tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&before))
		intents, err := readHeldIntentEvidence(ctx, tx, key.OrganizationID, key.OperationID)
		requireOK(t, err)
		requireOK(t, tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&after))
		if before.Before(deadline) != !wantQuiet || after.Before(deadline) != !wantQuiet {
			t.Fatalf("database query crossed the quiescence boundary %s", deadline)
		}
		if len(intents) != 1 || intents[0].Quiescent != wantQuiet {
			t.Errorf("%s quiescence = %+v, want %t", store.role, intents, wantQuiet)
			return nil
		}
		_, err = reviewHeldIntents(key.OperationID, intents, deploy.Skip)
		if wantQuiet {
			return err
		}
		wantError(t, err, errcode.REQ006)
		return nil
	}))
}

func TestHeldJournalProofExpiryBoundary(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, api := openFixture(t, API)
	_, signer := openFixture(t, Signer)
	n := createOperationFixture(t, ctx, api, 184, false, false)
	insertFixtureStep(t, ctx, worker, n, true)
	fence, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	var issued time.Time
	requireOK(t, worker.pool.QueryRow(ctx, "SELECT clock_timestamp()-interval '2 minutes'").Scan(&issued))
	signFixtureStep(t, ctx, worker, fence, issued)
	for _, offset := range []time.Duration{5*time.Second - time.Microsecond, 5*time.Second + time.Microsecond} {
		t.Run(offset.String(), func(t *testing.T) {
			setHeldFixtureJournalProof(t, ctx, issued.Add(30*time.Second+offset))
			for _, store := range []*Store{api, signer} {
				requireOK(t, withHeldEvidenceFixture(ctx, store, fence.Key, func(tx pgx.Tx) error {
					intents, err := readHeldIntentEvidence(ctx, tx, n.OrganizationID, n.OperationID)
					if err != nil {
						return err
					}
					_, err = reviewHeldIntents(n.OperationID, intents, deploy.Skip)
					if offset < 5*time.Second {
						if !errors.Is(err, errcode.REQ006) {
							t.Errorf("%s admitted proof before expiry +5s: %v", store.role, err)
						}
						return nil
					}
					return err
				}))
			}
		})
	}
}

func withHeldEvidenceFixture(ctx context.Context, store *Store, key ports.StepKey, read func(pgx.Tx) error) error {
	if store.role == Signer {
		return store.InSigningStep(ctx, scopeA.Ref().InstallationID, key, func(tx *SigningStepTx) error {
			return read(tx.tx)
		})
	}
	return store.InTenantTx(ctx, scopeA, ports.ReadOnly, func(_ context.Context, tx ports.TenantTx) error {
		return read(tx.(*tenantTx).raw)
	})
}

func setHeldFixtureJournalProof(t *testing.T, ctx context.Context, at time.Time) {
	t.Helper()
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	org := scopeA.Ref().OrganizationID
	agent := workID("00000000-0000-4000-8000-0000000000a6")
	const key = " WHERE (org_id,agent_id)=($1,$2)"
	var oldCounter pgtype.Int8
	var oldAt pgtype.Timestamptz
	requireOK(t, admin.QueryRow(ctx, "SELECT journal_proven_counter::bigint,journal_proven_at FROM codename.agent_progress_checkpoints"+key,
		org, agent).Scan(&oldCounter, &oldAt))
	t.Cleanup(func() {
		_, err := admin.Exec(context.WithoutCancel(ctx), "UPDATE codename.agent_progress_checkpoints SET journal_proven_counter=$3,journal_proven_at=$4"+key,
			org, agent, oldCounter, oldAt)
		requireOK(t, err)
		requireOK(t, admin.Close(context.WithoutCancel(ctx)))
	})
	_, err = admin.Exec(ctx, "UPDATE codename.agent_progress_checkpoints SET journal_proven_counter=counter,journal_proven_at=$3"+key, org, agent, at)
	requireOK(t, err)
}

func TestHeldRetrySignerRejectsReusedReviewDigest(t *testing.T) {
	ctx, worker := openWorkFixture(t)
	_, api := openFixture(t, API)
	_, signer := openFixture(t, Signer)
	admin, err := pgx.Connect(ctx, fixtureDSN(t, "test_admin"))
	requireOK(t, err)
	defer func() { requireOK(t, admin.Close(context.WithoutCancel(ctx))) }()
	ref := scopeA.Ref()
	ref.ProjectID, ref.EnvironmentID = workID(projectA), workID("00000000-0000-4000-8000-0000000000a3")
	scope, err := model.NewTenantScope(scopeA.Subject(), work.ScopeEnvironment, ref)
	requireOK(t, err)
	app := workID("00000000-0000-4000-8000-0000000000a8")
	parent := work.ID{0: 0x52, 6: 0x40, 8: 0x80, 15: 185}
	seedHeldAdoption(t, ctx, admin, scope, ports.HumanSession{ID: work.ID(scopeA.Subject().ID())}, app, parent)
	defer func() {
		_, err := admin.Exec(context.WithoutCancel(ctx), `UPDATE codename.operations
SET phase='Succeeded',finished_at=clock_timestamp(),reason=NULL WHERE (org_id,id)=($1,$2)`, ref.OrganizationID, parent)
		requireOK(t, err)
	}()
	n := ports.DispatchNotice{DispatchRef: ports.DispatchRef{OrganizationID: ref.OrganizationID}, OperationID: model.OperationID(parent), TrustGeneration: 1}
	var plan work.ID
	requireOK(t, admin.QueryRow(ctx, `UPDATE codename.operations SET phase='Queued',reason=NULL
WHERE (org_id,id)=($1,$2) RETURNING plan_id`, n.OrganizationID, parent).Scan(&plan))
	insertFixtureStep(t, ctx, worker, n, true)
	first, err := worker.Acquire(ctx, fixtureStepKey(n))
	requireOK(t, err)
	var issued time.Time
	requireOK(t, admin.QueryRow(ctx, "SELECT clock_timestamp()-interval '2 minutes'").Scan(&issued))
	signFixtureStep(t, ctx, worker, first, issued)
	var hold deploymentHold
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		hold, err = tx.(*tenantTx).reviewUnknownEffect(ctx, n.OperationID, deploy.Retry)
		return err
	}))
	snapshot, err := snapshotHeldReview(model.Operation{ID: n.OperationID, PlanID: model.PlanID(plan),
		Action: deploy.Action, Generation: 1, Scope: ref,
		Status: model.PhaseChange{Phase: model.OperationHeld, Reason: model.ReasonResultUnknown}}, hold)
	requireOK(t, err)
	binding, err := deploy.HeldReviewDigest(snapshot)
	requireOK(t, err)
	seedAppliedSignerRetry(t, ctx, admin, n, binding)

	step := ManagedStepEvidence{Lease: first, Project: ref.ProjectID, Environment: ref.EnvironmentID,
		Agent: hold.Retry.Agent, Target: hold.Retry.Target, Resource: workID("00000000-0000-4000-8000-0000000000a8"),
		Generation: 1, Fence: 1, Input: []byte("{}")}
	read := func(attempt uint32) HeldRetrySigningEvidence {
		t.Helper()
		step.Lease.Attempt = attempt
		var proof HeldRetrySigningEvidence
		requireOK(t, signer.InSigningStep(ctx, ref.InstallationID, first.Key, func(tx *SigningStepTx) error {
			var err error
			proof, err = tx.HeldRetryEvidence(ctx, step)
			return err
		}))
		return proof
	}
	if proof := read(2); proof.Plan == (work.ID{}) || proof.PriorAttempt != 1 {
		t.Fatal("the signer rejected the review for its approved successor")
	}
	// Bypass the worker's review binding to model a second signed intent from the first retry.
	_, err = admin.Exec(ctx, `UPDATE codename.operation_steps SET attempt=2,lease_fence=2
WHERE (org_id,operation_id,step_no)=($1,$2,$3)`, n.OrganizationID, work.ID(n.OperationID), int32(first.Key.Step))
	requireOK(t, err)
	second := first
	second.Attempt, second.Token = 2, 2
	signFixtureStep(t, ctx, worker, second, issued)
	if proof := read(3); proof.Plan != (work.ID{}) {
		t.Fatal("the signer accepted attempt 3 under the applied review for attempt 2")
	}
	t.Run("WorkerQuiescenceBoundary", func(t *testing.T) {
		checkAppliedHeldRetryBoundary(t, ctx, admin, worker, first.Key)
	})
}

func checkAppliedHeldRetryBoundary(t *testing.T, ctx context.Context, admin *pgx.Conn, worker *Store, key ports.StepKey) {
	t.Helper()
	args := sqlgen.ReadAppliedHeldRetryParams{
		OrgID: postgresID(key.OrganizationID), OperationID: postgresID(work.ID(key.OperationID)),
		StepNo: int32(key.Step), Attempt: 1, Source: heldSource(key.OperationID),
	}
	for _, test := range []struct {
		name       string
		expiredFor string
		ready      bool
	}{
		{"BeforeQuiescence", "33 seconds", false},
		{"AfterQuiescence", "37 seconds", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := admin.Exec(ctx, `UPDATE codename.step_signing_intents
SET issued_at=statement_timestamp()-$5::interval-interval '30 seconds',
    expires_at=statement_timestamp()-$5::interval
WHERE (org_id,operation_id,step_no,attempt)=($1,$2,$3,$4)`, args.OrgID, args.OperationID, args.StepNo, args.Attempt, test.expiredFor)
			requireOK(t, err)
			requireOK(t, worker.inWorkerTx(ctx, key.OrganizationID, func(_ pgx.Tx, q *sqlgen.Queries) error {
				_, err := q.ReadAppliedHeldRetry(ctx, args)
				if !test.ready {
					wantError(t, err, pgx.ErrNoRows)
					return nil
				}
				return err
			}))
		})
	}
}

func seedAppliedSignerRetry(t *testing.T, ctx context.Context, admin *pgx.Conn, n ports.DispatchNotice, binding work.Digest) {
	t.Helper()
	_, err := admin.Exec(ctx, `WITH reviewed AS (
  INSERT INTO codename.change_plans (org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,
    input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,base_generation,base_policy_generation,trust_generation,
    risk_level,impact,change_count,phase,expires_at)
  SELECT org_id,gen_random_uuid(),project_id,environment_id,actor_id,'human','planResolveHeldOperation','Operation',id,
    sha256('input'),$3,sha256('plan'),'{"resolution":"retry"}','[]',1,1,1,'sensitive','instant',1,'Applied',now()+interval '1 minute'
  FROM codename.operations WHERE (org_id,id)=($1,$2) RETURNING *
), resolution AS (
  INSERT INTO codename.operations (org_id,id,project_id,environment_id,plan_id,plan_digest,actor_id,subject_kind,subject_id,
    action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase,finished_at)
  SELECT org_id,gen_random_uuid(),project_id,environment_id,id,plan_digest,actor_id,subject_kind,subject_id,action,
    'environment','managed',actor_id,1,1,'Succeeded',now() FROM reviewed
  RETURNING org_id,id,project_id,environment_id
)
INSERT INTO codename.domain_events (org_id,id,project_id,environment_id,event_type,source,occurred_at,payload)
SELECT org_id,gen_random_uuid(),project_id,environment_id,'example.codename.deployment.retry',$4,now(),
  jsonb_build_object('OperationRef',id) FROM resolution`, n.OrganizationID, work.ID(n.OperationID), binding[:], heldSource(n.OperationID))
	requireOK(t, err)
}
