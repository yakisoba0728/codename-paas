//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

type actionRegistry struct{}

func (actionRegistry) Lookup(action model.Action) (ports.PlanHandler, bool) {
	if action != "planProjectCreate" && action != "planServerRemove" && action != deploy.Action {
		return nil, false
	}
	return func(context.Context, ports.TenantTx, model.ChangePlan) error {
		return nil
	}, true
}

type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

func (f *apiFixture) verifyPlanStorage(t *testing.T, admin *pgx.Conn, dsns map[string]string, installation work.ID, keyData []byte,
	sessionToken string, apiToken server.TokenIssued, otherOrg work.ID) {
	t.Helper()
	store, err := postgres.Open(f.ctx, dsns["api"], postgres.API, 4)
	require(t, err)
	defer store.Close()
	key := secretvalue.New(keyData)
	defer key.Destroy()
	backend, err := postgres.NewIdentityStore(store, installation, key)
	require(t, err)
	f.checkStoreScope(t, store, backend, installation, key)
	clock := &testClock{now: time.Now()}
	auth, err := identity.New(backend, clock, id.Random{}, installation, key)
	require(t, err)
	var reviewedRisk model.Risk
	planStore := postgres.NewPlanStore(backend, func(ctx context.Context, tx ports.TenantTx, action model.Action,
		resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
		result, err := evaluateProjectPlan(ctx, tx, action, resource, input)
		if action == "planProjectCreate" && reviewedRisk != "" {
			result.Risk = reviewedRisk
		}
		return result, err
	})
	auditService := audit.New(backend, func(action model.Action) bool {
		_, ok := policy.Lookup(action)
		return ok
	})
	service, err := plans.New(planStore, planStore, actionRegistry{}, auditService, clock, id.Random{}, auth, auth.ConsumeConfirmationInTx, key)
	require(t, err)
	pat := secretvalue.New([]byte(apiToken.Token))
	defer pat.Destroy()
	automation, err := auth.AuthenticateToken(f.ctx, identity.TokenPAT, pat, netip.MustParseAddr("127.0.0.1"))
	require(t, err)
	scope, err := model.NewTenantScope(automation.Principal, work.ScopeOrganization, automation.Scope)
	require(t, err)
	sessionValue := secretvalue.New([]byte(sessionToken))
	defer sessionValue.Destroy()
	session, err := auth.AuthenticateSession(f.ctx, sessionValue)
	require(t, err)
	principal, err := model.NewSubject(session.Subject, model.SubjectHuman)
	require(t, err)
	human, err := model.NewTenantScope(principal, work.ScopeOrganization, scope.Ref())
	require(t, err)
	ctx := backend.WithSession(ports.WithRequestID(f.ctx, model.RequestID(newFixtureID(t))), session)

	t.Run("PATCannotApplyElevatedRisk", func(t *testing.T) {
		request := plans.CreateRequest{Scope: scope, Action: "planProjectCreate", Target: newFixtureID(t),
			RequestID: model.RequestID(newFixtureID(t)), IdempotencyKey: rand.Text(), Input: map[string]string{"name": "risk-fixture"}}
		plan, err := service.Create(ctx, request)
		require(t, err)
		defer func() { reviewedRisk = "" }()
		for _, risk := range []model.Risk{model.RiskSensitive, model.RiskDestructive} {
			reviewedRisk = risk
			_, err = service.Apply(ctx, plans.ApplyRequest{Scope: scope, RequestID: request.RequestID,
				PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
			expectCode(t, err, errcode.AUTH002)
			request.IdempotencyKey = rand.Text()
			_, err = service.Create(ctx, request)
			expectCode(t, err, errcode.AUTH002)
		}
	})
	checkPGApproverMFA(t, ctx, admin, planStore, backend, service, human, session)
	t.Log("plan create and apply with a PAT")
	operation := f.checkPlanReplay(t, admin, service, ctx, scope)
	f.checkOperationLookup(t, admin, operation, apiToken.Token, sessionToken, otherOrg)
	clock.now = time.Unix((f.step+3)*30, 0)
	t.Log("issue AI credential under step-up")
	ai := f.issueScopedToken(t, ctx, backend, auth, human, session, identity.TokenSpec{
		Kind: identity.TokenAI, Scope: human.Ref(), Permissions: []string{"projects:write"}, Toolsets: []string{"config"}, Risk: model.RiskChange,
		IPs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}, f.step+3)
	defer ai.Value.Destroy()
	aiCredential, err := auth.AuthenticateToken(ctx, identity.TokenAI, ai.Value, netip.MustParseAddr("127.0.0.1"))
	require(t, err)
	_, err = auth.AuthenticateToken(ctx, identity.TokenAI, ai.Value, netip.MustParseAddr("192.0.2.1"))
	expectCode(t, err, errcode.AUTH001)
	aiScope, err := model.NewTenantScope(aiCredential.Principal, work.ScopeOrganization, aiCredential.Scope)
	require(t, err)
	t.Log("reserve three approval slots")
	items := f.checkApprovalSlots(t, ctx, backend, service, aiScope)
	t.Log("approve plan batch using a bound proof")
	f.checkApprovalStepUp(t, ctx, backend, auth, service, human, session, clock, items, sessionToken)
	f.checkApprovedApply(t, ctx, service, aiScope, items[0])
	t.Run("ApprovalDatabaseExpiry", func(t *testing.T) {
		f.checkApprovalDatabaseExpiry(t, ctx, admin, backend, planStore, service, aiScope, items[1], clock)
	})
	f.checkHumanApply(t, ctx, service, planStore, human)
	t.Log("revoke issued credential under the upgrade write hold")
	f.checkCredentialRevocation(t, admin, ctx, auth, human, session, clock, ai, sessionToken)
	f.checkConfirmation(t, admin, ctx, backend, auth, human, session, clock, operation)
	t.Run("HeldRetry", func(t *testing.T) {
		f.checkHeldRetry(t, admin, ctx, backend, auth, human, session, clock, key, dsns["worker"], sessionToken)
	})

	heldExecution := f.checkReleaseProcess(t, admin, ctx, backend, auth, human, session, sessionToken, clock)
	t.Run("Fleet", func(t *testing.T) {
		fleetFixture{apiFixture: f, admin: admin, ctx: ctx, backend: backend, auth: auth, scope: human,
			session: session, clock: clock, human: sessionToken, pat: apiToken.Token, otherOrg: otherOrg, gatewayDSN: dsns["gateway"],
			signerDSN: dsns["signer"]}.run(t)
	})
	approver := addPlanApprover(t, f, admin, installation, keyData)
	approver.login(t, f, time.Now().Unix()/30)
	approver.bind(t, f.ctx, backend, auth)
	if f.migratorDSN != "" {
		owner := &planApprover{session: session, ctx: ctx, totpKey: f.totpKey, lastStep: f.step}
		prove := func(t *testing.T, intent ports.ActionIntent) string { return owner.prove(t, auth, clock, intent) }
		t.Run("BackupConfiguration", func(t *testing.T) {
			f.checkBackupConfiguration(t, admin, ctx, human.Ref(), sessionToken, apiToken.Token, prove)
		})
		t.Run("BackupJobs", func(t *testing.T) {
			f.checkBackupJobs(t, admin, ctx, human.Ref(), sessionToken, apiToken.Token, prove)
		})
	}
	t.Run("EdgeApproval", func(t *testing.T) {
		f.checkNotificationApproval(t, ctx, backend, auth, human, session, sessionToken, clock)
	})
	t.Run("HeldSkipAndRollback", func(t *testing.T) { heldExecution(t, approver) })
	t.Run("SourceIntake", func(t *testing.T) {
		f.checkSupplyIntake(t, ctx, admin, store, backend, auth, human, key)
	})
}

func (f *apiFixture) checkStoreScope(t *testing.T, store *postgres.Store, backend *postgres.IdentityStore,
	installation work.ID, key secretvalue.Value) {
	t.Helper()
	org, err := backend.OwnerOrganization(f.ctx)
	require(t, err)
	if org != f.org {
		t.Fatal("fixed installation did not resolve its owner organization")
	}
	_, err = postgres.NewIdentityStore(store, work.ID{}, key)
	if !errors.Is(err, postgres.ErrPoolConfiguration) {
		t.Fatal("identity store accepted an unspecified installation")
	}
	invalid := secretvalue.New([]byte{1})
	defer invalid.Destroy()
	_, err = postgres.NewIdentityStore(store, installation, invalid)
	if !errors.Is(err, postgres.ErrPoolConfiguration) {
		t.Fatal("identity store accepted a malformed key")
	}
	err = backend.InIdentityTx(f.ctx, newFixtureID(t), func(context.Context, identity.Rows) error {
		t.Error("identity transaction crossed installations")
		return nil
	})
	if !errors.Is(err, postgres.ErrTenantScope) {
		t.Fatal("identity transaction did not reject another installation")
	}
	_, err = backend.InTenant(nil)
	if !errors.Is(err, postgres.ErrTenantScope) {
		t.Fatal("identity rows accepted an unbound transaction")
	}
	subject, err := model.NewSubject(model.SubjectID(f.subject), model.SubjectHuman)
	require(t, err)
	foreignScope, err := model.NewTenantScope(subject, work.ScopeOrganization,
		model.ScopeRef{InstallationID: newFixtureID(t), OrganizationID: f.org})
	require(t, err)
	if err := backend.InTenantTx(f.ctx, foreignScope, ports.ReadOnly, func(context.Context, ports.TenantTx) error {
		t.Error("tenant transaction crossed installations")
		return nil
	}); !errors.Is(err, postgres.ErrTenantScope) {
		t.Fatal("tenant transaction did not reject another installation")
	}
}

func evaluateProjectPlan(_ context.Context, _ ports.TenantTx, action model.Action, resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
	var body struct{ Name string }
	if json.Unmarshal(input, &body) != nil || body.Name == "" {
		return postgres.PlanEvaluation{}, errcode.REQ006
	}
	rule, ok := policy.Lookup(action)
	if !ok {
		return postgres.PlanEvaluation{}, errcode.AUTH002
	}
	resource.Resource.Generation = 1
	return postgres.PlanEvaluation{Resource: resource, Risk: rule.Risk, SubjectName: body.Name,
		DiffDigest: sha256.Sum256([]byte(body.Name)), Changes: []plans.ChangeUnit{{Target: resource.Resource.ID, Transition: action}}}, nil
}

func (f *apiFixture) checkPlanReplay(t *testing.T, admin *pgx.Conn, service *plans.Service, ctx context.Context, scope model.TenantScope) model.Operation {
	t.Helper()
	request := plans.CreateRequest{Scope: scope, Action: "planProjectCreate", Target: newFixtureID(t),
		RequestID: model.RequestID(newFixtureID(t)), IdempotencyKey: rand.Text(), Input: map[string]string{"name": "fixture"}}
	results := make(chan struct {
		plan model.ChangePlan
		err  error
	}, 2)
	for range 2 {
		go func() {
			plan, err := service.Create(ctx, request)
			results <- struct {
				plan model.ChangePlan
				err  error
			}{plan, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent create: %v / %v", first.err, second.err)
	}
	plan := first.plan
	if plan.ID != second.plan.ID || plan.Phase != model.PlanReady {
		t.Fatal("concurrent create returned different or unready plans")
	}

	request.Input = map[string]string{"name": "changed"}
	_, err := service.Create(ctx, request)
	expectCode(t, err, errcode.PLAN004)
	got, err := service.Get(ctx, scope, request.RequestID, plan.ID)
	require(t, err)
	if got != plan {
		t.Fatal("reloaded plan differs")
	}
	_, err = service.Get(ctx, scope, request.RequestID, model.PlanID(newFixtureID(t)))
	expectCode(t, err, errcode.RES001)

	apply := plans.ApplyRequest{Scope: scope, RequestID: request.RequestID, PlanID: plan.ID, IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()}
	execute(t, f.ctx, admin, "ALTER TABLE codename.audit_events ADD CONSTRAINT test_apply_audit_failure CHECK (action <> 'applyChangePlan') NOT VALID")
	_, err = service.Apply(ctx, apply)
	expectCode(t, err, errcode.PLATFORM001)
	execute(t, f.ctx, admin, "ALTER TABLE codename.audit_events DROP CONSTRAINT test_apply_audit_failure")
	result, err := service.Apply(ctx, apply)
	require(t, err)
	if result.Replayed || result.Operation.Status.Phase != model.OperationQueued {
		t.Fatal("apply was committed before the failed audit or did not queue the operation")
	}
	replay, err := service.Apply(ctx, apply)
	require(t, err)
	if !replay.Replayed || replay.Operation != result.Operation {
		t.Fatal("apply replay did not return the original operation")
	}
	return result.Operation
}

func (f *apiFixture) checkOperationLookup(t *testing.T, admin *pgx.Conn, operation model.Operation, token, session string, otherOrg work.ID) {
	t.Helper()
	path := "/api/v1/operations/"
	var found server.Operation
	f.call(t, false, "GET", path+work.ID(operation.ID).String(), token, nil, 200, &found)
	if work.ID(found.Metadata.Uid) != work.ID(operation.ID) || found.Metadata.Org == nil || work.ID(*found.Metadata.Org) != f.org {
		t.Fatal("operation did not bind to the scoped token")
	}
	f.call(t, false, "GET", path+work.ID(operation.ID).String(), session, nil, 200, &server.Operation{})
	f.call(t, false, "GET", path+work.ID(operation.ID).String(), forgedPAT(), nil, 401, nil)

	otherPlan, otherOperation := newFixtureID(t), newFixtureID(t)
	_, err := admin.Exec(f.ctx, `INSERT INTO codename.change_plans
(org_id,id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,
 base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,'human','planProjectCreate','Organization',$1,decode(repeat('11',32),'hex'),decode(repeat('22',32),'hex'),
decode(repeat('33',32),'hex'),'{}','[]',1,1,1,'change','instant',1,'Applied',now()+interval '2 hours')`,
		otherOrg.String(), otherPlan.String(), f.subject.String())
	require(t, err)
	_, err = admin.Exec(f.ctx, `INSERT INTO codename.operations
(org_id,id,plan_id,plan_digest,actor_id,subject_kind,subject_id,action,scope_kind,authority,authority_ref,trust_generation,policy_generation,phase)
VALUES ($1,$2,$3,decode(repeat('33',32),'hex'),$4,'Organization',$1,'planProjectCreate','organization','managed',$4,1,1,'Queued')`,
		otherOrg.String(), otherOperation.String(), otherPlan.String(), f.subject.String())
	require(t, err)
	_, err = admin.Exec(f.ctx, "INSERT INTO codename.operation_index (id,org_id) VALUES ($1,$2)", otherOperation.String(), otherOrg.String())
	require(t, err)
	f.call(t, false, "GET", path+otherOperation.String(), session, nil, 404, nil)
	f.call(t, false, "GET", path+otherOperation.String(), token, nil, 404, nil)
	f.call(t, false, "GET", path+newFixtureID(t).String(), token, nil, 404, nil)
}

func forgedPAT() string {
	var raw [32]byte
	rand.Read(raw[:])
	return "cdn_pat_" + base64.RawURLEncoding.EncodeToString(raw[:])
}

func (f *apiFixture) issueScopedToken(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service,
	scope model.TenantScope, session ports.HumanSession, spec identity.TokenSpec, step int64) identity.IssuedToken {
	t.Helper()
	intent, err := identity.TokenIntent(spec)
	require(t, err)
	proof := f.proveIntent(t, ctx, auth, session, intent, step)
	defer proof.Destroy()
	ctx = ports.WithRequestID(ctx, model.RequestID(newFixtureID(t)))
	var token identity.IssuedToken
	require(t, backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		token, err = auth.IssueTokenInTx(ctx, tx, session, spec, proof)
		return err
	}))
	return token
}

func (f *apiFixture) proveIntent(t *testing.T, ctx context.Context, auth *identity.Service, session ports.HumanSession,
	intent ports.ActionIntent, step int64) secretvalue.Value {
	t.Helper()
	challenge, err := auth.Begin(ctx, session, intent, nil)
	require(t, err)
	value := secretvalue.New([]byte(f.code(step)))
	defer value.Destroy()
	proof, err := auth.Verify(ctx, session, challenge.ID, value)
	require(t, err)
	return proof
}

func (f *apiFixture) checkApprovalSlots(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, service *plans.Service,
	scope model.TenantScope) []plans.ApprovalItem {
	t.Helper()
	created := make([]model.ChangePlan, 0, 3)
	request := plans.CreateRequest{Scope: scope, Action: "planProjectCreate", RequestID: model.RequestID(newFixtureID(t)), Input: map[string]string{"name": "approval"}}
	for range 3 {
		request.Target, request.IdempotencyKey = newFixtureID(t), rand.Text()
		plan, err := service.Create(ctx, request)
		require(t, err)
		if plan.Phase != model.PlanAwaitingApproval {
			t.Fatal("AI plan bypassed approval")
		}
		created = append(created, plan)
	}
	previousTarget := request.Target
	request.Target, request.IdempotencyKey = newFixtureID(t), rand.Text()
	_, err := service.Create(ctx, request)
	expectCode(t, err, errcode.AI003)
	request.Target, request.IdempotencyKey = previousTarget, rand.Text()
	replacement, err := service.Create(ctx, request)
	require(t, err)
	plan, err := service.Get(ctx, scope, request.RequestID, created[2].ID)
	require(t, err)
	if plan.Phase != model.PlanSuperseded {
		t.Fatal("replacement did not free the superseded plan's slot")
	}
	planStore := postgres.NewPlanStore(backend, evaluateProjectPlan)
	var items []plans.ApprovalItem
	require(t, backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := planStore.InTenant(tx)
		if err != nil {
			return err
		}
		for _, plan := range []model.ChangePlan{created[0], created[1], replacement} {
			approval, err := rows.ApprovalForPlan(ctx, plan.ID)
			if err != nil {
				return err
			}
			items = append(items, plans.ApprovalItem{ID: approval.ID, PlanID: plan.ID, Digest: plan.Digest})
		}
		return nil
	}))
	return items
}

func (f *apiFixture) checkApprovalStepUp(t *testing.T, ctx context.Context, backend *postgres.IdentityStore, auth *identity.Service,
	service *plans.Service, human model.TenantScope, session ports.HumanSession, clock *testClock, items []plans.ApprovalItem, sessionToken string) {
	t.Helper()
	reversed := []plans.ApprovalItem{items[1], items[0]}
	batch := make([]server.ApprovalBatchItem, 0, len(reversed))
	for _, item := range reversed {
		resolved, err := backend.ResolveApproval(ctx, human, item.ID)
		require(t, err)
		if resolved != item {
			t.Fatal("approval ID was not scoped to its stored plan digest")
		}
		batch = append(batch, server.ApprovalBatchItem{ApprovalId: server.UID(item.ID), PlanDigest: "sha256:" + item.Digest.String()})
	}
	var challenge server.StepUpChallenge
	f.call(t, false, "POST", "/api/v1/auth/step-up/challenge", sessionToken, map[string]any{
		"operation": "approveApprovalBatch", "orgRef": human.Ref().OrganizationID, "approvalBatch": batch,
	}, 200, &challenge)
	clock.now = time.Unix((f.step+4)*30, 0)
	value := secretvalue.New([]byte(f.code(f.step + 4)))
	defer value.Destroy()
	proof, err := auth.Verify(ctx, session, model.ChallengeID(challenge.ChallengeId), value)
	require(t, err)
	defer proof.Destroy()
	request := plans.ApprovalRequest{Scope: human, Session: session, Items: items[:2], Proof: proof, RequestID: model.RequestID(newFixtureID(t))}
	different := request
	different.Items = []plans.ApprovalItem{items[0], items[2]}
	expectCode(t, service.DecideApproval(ctx, different), errcode.AUTH003)
	require(t, service.DecideApproval(ctx, request))
	expectCode(t, service.DecideApproval(ctx, request), errcode.APPROVAL001)
}

func (f *apiFixture) checkCredentialRevocation(t *testing.T, admin *pgx.Conn, ctx context.Context, auth *identity.Service,
	human model.TenantScope, session ports.HumanSession, clock *testClock, token identity.IssuedToken, sessionToken string) {
	t.Helper()
	// UP-F-11: revocation narrows access, so it stays open while a failed upgrade holds writes.
	hold := func(locked bool) {
		tag, err := admin.Exec(ctx, "UPDATE codename.installations SET upgrade_failed_locked=$1 WHERE id=$2",
			locked, human.Ref().InstallationID.String())
		require(t, err)
		if tag.RowsAffected() != 1 {
			t.Fatal("upgrade write hold did not match the installation")
		}
	}
	hold(true)
	defer hold(false)
	clock.now = time.Unix((f.step+5)*30, 0)
	intent, err := identity.RevokeTokenIntent(human.Ref(), token.ID)
	require(t, err)
	revocation := map[string]any{
		"operation": "revokeToken", "orgRef": human.Ref().OrganizationID, "targetRef": token.ID,
		"requestDigest": "sha256:" + intent.Digest.String(),
	}
	var challenge, replay server.StepUpChallenge
	f.call(t, false, "POST", "/api/v1/auth/step-up/challenge", sessionToken, revocation, 200, &challenge)
	evidence := secretvalue.New([]byte(f.code(f.step + 5)))
	defer evidence.Destroy()
	proof, err := auth.Verify(ctx, session, model.ChallengeID(challenge.ChallengeId), evidence)
	require(t, err)
	defer proof.Destroy()
	// R6DRO-013: verification under the hold still records the used TOTP
	// step, and only a revocation starts a step-up.
	f.call(t, false, "POST", "/api/v1/auth/step-up/challenge", sessionToken, revocation, 200, &replay)
	_, err = auth.Verify(ctx, session, model.ChallengeID(replay.ChallengeId), evidence)
	expectCode(t, err, errcode.AUTH003)
	other := f.send(f.ctx, false, "POST", "/api/v1/auth/step-up/challenge", sessionToken, map[string]any{
		"operation": "createToken", "orgRef": human.Ref().OrganizationID, "requestDigest": "sha256:" + intent.Digest.String(),
	}, nil)
	require(t, other.err)
	var refusal struct{ Code string }
	if other.status != 503 || json.Unmarshal(other.body, &refusal) != nil || refusal.Code != string(errcode.PLATFORM002) {
		t.Fatalf("step-up for token issuance under the upgrade write hold: HTTP %d (%s)", other.status, refusal.Code)
	}
	var header string
	require(t, proof.Reveal(func(raw []byte) error {
		header = strings.TrimPrefix(string(raw), "cdn_step_")
		return nil
	}))
	path := "/api/v1/organizations/" + human.Ref().OrganizationID.String() + "/tokens/"
	revokePath := path + token.ID.String() + "/revoke"
	body := map[string]string{}
	peer := netip.MustParseAddr("127.0.0.1")
	t.Run("RevokeForgedProof", func(t *testing.T) {
		var problem server.Problem
		f.callHeaders(t, false, "POST", revokePath, sessionToken, body, map[string]string{
			"Idempotency-Key": rand.Text(), "Codename-Step-Up": strings.Repeat("A", 43),
		}, 403, &problem)
		if problem.Code != string(errcode.AUTH003) {
			t.Fatalf("unexpected step-up denial: %s", problem.Code)
		}
		_, err := auth.AuthenticateToken(ctx, identity.TokenAI, token.Value, peer)
		require(t, err)
	})
	var revoked, replayed server.TokenMetadata
	headers := map[string]string{"Idempotency-Key": rand.Text(), "Codename-Step-Up": header}
	f.callHeaders(t, false, "POST", revokePath, sessionToken, body, headers, 200, &revoked)
	if work.ID(revoked.Uid) != token.ID || revoked.RevokedAt == nil {
		t.Fatal("revocation did not return updated token metadata")
	}
	f.callHeaders(t, false, "POST", revokePath, sessionToken, body, headers, 200, &replayed)
	if !reflect.DeepEqual(revoked, replayed) {
		t.Fatalf("replayed metadata = %+v, original = %+v", replayed, revoked)
	}
	var problem server.Problem
	f.callHeaders(t, false, "POST", path+newFixtureID(t).String()+"/revoke", sessionToken, body, headers, 409, &problem)
	if problem.Code != string(errcode.PLAN004) {
		t.Fatalf("unexpected idempotency conflict: %s", problem.Code)
	}
	_, err = auth.AuthenticateToken(ctx, identity.TokenAI, token.Value, peer)
	expectCode(t, err, errcode.AUTH001)
}

func (f *apiFixture) checkApprovedApply(t *testing.T, ctx context.Context, service *plans.Service, scope model.TenantScope, item plans.ApprovalItem) {
	t.Helper()
	request := plans.ApplyRequest{Scope: scope, RequestID: model.RequestID(newFixtureID(t)), PlanID: item.PlanID,
		IfMatch: plans.ETag(item.Digest), ApprovalID: item.ID, IdempotencyKey: rand.Text()}
	result, err := service.Apply(ctx, request)
	require(t, err)
	if result.Operation.PlanID != item.PlanID {
		t.Fatal("approved apply did not bind its plan")
	}
}

func (f *apiFixture) checkHumanApply(t *testing.T, ctx context.Context, service *plans.Service, store *postgres.PlanStore, human model.TenantScope) {
	t.Helper()
	resource := ports.ScopedResource{Scope: human.Ref(), Resource: work.ResourceRef{ID: newFixtureID(t)}}
	decision, err := policy.New(store).Decide(ctx, human.Subject(), "planProjectCreate", resource,
		ports.PolicySnapshot{Generation: 1, Risk: model.RiskChange})
	require(t, err)
	if !decision.Allowed {
		t.Fatal("active administrator was denied by persisted policy")
	}
	plan, err := service.Create(ctx, plans.CreateRequest{Scope: human, RequestID: model.RequestID(newFixtureID(t)), Target: resource.Resource.ID,
		Action: "planProjectCreate", Input: map[string]string{"name": "human"}, IdempotencyKey: rand.Text()})
	require(t, err)
	result, err := service.Apply(ctx, plans.ApplyRequest{Scope: human, RequestID: model.RequestID(newFixtureID(t)), PlanID: plan.ID,
		IfMatch: plans.ETag(plan.Digest), IdempotencyKey: rand.Text()})
	require(t, err)
	if result.Operation.PlanID != plan.ID {
		t.Fatal("managed human operation did not retain the accepted plan")
	}
	destructive, err := service.Create(ctx, plans.CreateRequest{Scope: human, RequestID: model.RequestID(newFixtureID(t)),
		Target: newFixtureID(t), Action: "planServerRemove", Input: map[string]string{"name": "preview-server"},
		IdempotencyKey: rand.Text()})
	require(t, err)
	if destructive.Risk != model.RiskDestructive {
		t.Fatal("destructive plan risk did not persist")
	}

}

func (f *apiFixture) checkConfirmation(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, human model.TenantScope, session ports.HumanSession, clock *testClock, operation model.Operation) {
	t.Helper()
	ref := human.Ref()
	ref.ProjectID, ref.EnvironmentID = newFixtureID(t), newFixtureID(t)
	_, err := admin.Exec(ctx, "INSERT INTO codename.projects (org_id,id,name) VALUES ($1,$2,'confirm-project')",
		ref.OrganizationID.String(), ref.ProjectID.String())
	require(t, err)
	_, err = admin.Exec(ctx, "INSERT INTO codename.environments (org_id,project_id,id,name) VALUES ($1,$2,$3,'confirm-env')",
		ref.OrganizationID.String(), ref.ProjectID.String(), ref.EnvironmentID.String())
	require(t, err)
	project, err := backend.ResolveEnvironment(ctx, ref.OrganizationID, ref.EnvironmentID, human.Subject())
	require(t, err)
	if project != ref.ProjectID {
		t.Fatal("environment parent did not resolve in its scoped organization")
	}
	scope, err := model.NewTenantScope(human.Subject(), work.ScopeEnvironment, ref)
	require(t, err)
	clock.now = time.Unix((f.step+6)*30, 0)
	token := f.issueScopedToken(t, ctx, backend, auth, scope, session, identity.TokenSpec{
		Kind: identity.TokenConfirmation, Scope: ref, Risk: model.RiskSensitive, MaxChanges: 2,
	}, f.step+6)
	defer token.Value.Destroy()
	plan := model.ChangePlan{ID: model.PlanID(newFixtureID(t)), Scope: ref, Risk: model.RiskSensitive}
	_, err = admin.Exec(ctx, `INSERT INTO codename.change_plans
(org_id,id,project_id,environment_id,actor_id,actor_kind,action,subject_kind,subject_id,input_digest,diff_digest,plan_digest,typed_input,sanitized_diff,
 base_generation,base_policy_generation,trust_generation,risk_level,impact,change_count,phase,expires_at)
VALUES ($1,$2,$3,$4,$5,'human','planEnvironmentAIPolicy','Environment',$4,decode(repeat('11',32),'hex'),
decode(repeat('22',32),'hex'),decode(repeat('44',32),'hex'),'{}','[]',1,1,1,'sensitive','instant',1,'Ready',now()+interval '2 hours')`,
		ref.OrganizationID.String(), work.ID(plan.ID).String(), ref.ProjectID.String(), ref.EnvironmentID.String(), f.subject.String())
	require(t, err)
	consume := func() error {
		return backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			return auth.ConsumeConfirmationInTx(ctx, tx, plan, 1, 1, token.Value)
		})
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- consume() }()
	}
	wins := 0
	for range 2 {
		err := <-results
		if err == nil {
			wins++
		} else {
			expectCode(t, err, errcode.APPROVAL003)
		}
	}
	if wins != 1 {
		t.Fatal("one-time confirmation did not have exactly one consumer")
	}
	f.checkDestructiveConfirmation(t, admin, ctx, backend, auth, scope, session, clock, plan.ID)
	f.checkScopedCI(t, admin, ctx, backend, auth, scope, session, clock, operation)

}

func (f *apiFixture) checkDestructiveConfirmation(t *testing.T, admin *pgx.Conn, ctx context.Context,
	backend *postgres.IdentityStore, auth *identity.Service, scope model.TenantScope, session ports.HumanSession,
	clock *testClock, planID model.PlanID) {
	t.Helper()
	_, err := admin.Exec(ctx, "UPDATE codename.change_plans SET risk_level='destructive',subject_name='confirm-env' WHERE id=$1", work.ID(planID).String())
	require(t, err)
	digest := work.Digest{}
	for i := range digest {
		digest[i] = 0x44
	}
	resolved, err := backend.ResolvePlanDigest(ctx, scope, digest)
	require(t, err)
	if resolved != planID {
		t.Fatal("confirmation plan was not resolved by scoped digest")
	}
	_, err = backend.ResolvePlanDigest(ctx, scope, sha256.Sum256([]byte("unknown-plan")))
	expectCode(t, err, errcode.RES001)
	clock.now = time.Unix((f.step+7)*30, 0)
	token := f.issueScopedToken(t, ctx, backend, auth, scope, session, identity.TokenSpec{
		Kind: identity.TokenConfirmation, Scope: scope.Ref(), Risk: model.RiskDestructive, PlanID: planID, PlanDigest: digest,
	}, f.step+7)
	defer token.Value.Destroy()
	clock.now = time.Unix((f.step+8)*30, 0)
	intent, err := identity.RevokeTokenIntent(scope.Ref(), token.ID)
	require(t, err)
	proof := f.proveIntent(t, ctx, auth, session, intent, f.step+8)
	defer proof.Destroy()
	ctx = ports.WithRequestID(ctx, model.RequestID(newFixtureID(t)))
	require(t, backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		return auth.RevokeTokenInTx(ctx, tx, session, token.ID, proof)
	}))
	err = backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		plan := model.ChangePlan{ID: planID, Scope: scope.Ref(), Risk: model.RiskDestructive, Digest: digest}
		return auth.ConsumeConfirmationInTx(ctx, tx, plan, 1, 1, token.Value)
	})
	expectCode(t, err, errcode.AUTH001)
}

func (f *apiFixture) checkScopedCI(t *testing.T, admin *pgx.Conn, ctx context.Context, backend *postgres.IdentityStore,
	auth *identity.Service, scope model.TenantScope, session ports.HumanSession, clock *testClock, operation model.Operation) {
	t.Helper()
	ref, application := scope.Ref(), newFixtureID(t)
	spec := identity.TokenSpec{Kind: identity.TokenCI, Scope: ref, Application: application, Permissions: []string{"operations:read"}}
	clock.now = time.Unix((f.step+9)*30, 0)
	intent, err := identity.TokenIntent(spec)
	require(t, err)
	proof := f.proveIntent(t, ctx, auth, session, intent, f.step+9)
	defer proof.Destroy()
	ctx = ports.WithRequestID(ctx, model.RequestID(newFixtureID(t)))
	var token identity.IssuedToken
	issue := func() error {
		return backend.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
			var err error
			token, err = auth.IssueTokenInTx(ctx, tx, session, spec, proof)
			return err
		})
	}
	expectCode(t, issue(), errcode.RES001)
	_, err = admin.Exec(ctx, `INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec)
VALUES($1,$2,$3,$4,'scoped-ci',decode(repeat('55',32),'hex'),'{}')`, ref.OrganizationID.String(),
		ref.ProjectID.String(), ref.EnvironmentID.String(), application.String())
	require(t, err)
	require(t, issue())
	defer token.Value.Destroy()
	var bearer string
	require(t, token.Value.Reveal(func(data []byte) error { bearer = string(data); return nil }))
	f.call(t, false, "GET", "/api/v1/operations/"+work.ID(operation.ID).String(), bearer, nil, 404, nil)
	planStore := postgres.NewPlanStore(backend, evaluateProjectPlan)
	access, err := planStore.Access(ctx, scope.Subject(), ports.ScopedResource{Scope: ref})
	require(t, err)
	if access.Generation != 1 {
		t.Fatal("environment policy generation was not loaded")
	}
	ref.EnvironmentID = work.ID{}
	_, err = planStore.Access(ctx, scope.Subject(), ports.ScopedResource{Scope: ref})
	require(t, err)
	_, err = backend.ResolveEnvironment(ctx, ref.OrganizationID, newFixtureID(t), scope.Subject())
	expectCode(t, err, errcode.RES001)
}

func expectCode(t *testing.T, err error, code errcode.Code) {
	t.Helper()
	if !errors.Is(err, code) && (err == nil || errcode.Of(err) != code) {
		var sqlError interface{ SQLState() string }
		if errors.As(err, &sqlError) {
			t.Fatalf("error %v (SQLSTATE %s), want %s", err, sqlError.SQLState(), code)
		}
		t.Fatalf("error %v, want %s", err, code)
	}
}
