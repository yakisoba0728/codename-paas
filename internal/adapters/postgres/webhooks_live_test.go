package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5"
)

func verifyPostgresWebhook(t *testing.T, ctx context.Context, api, worker *Store, scope model.TenantScope, app work.ID) {
	t.Helper()
	_, recovery := openFixture(t, Recovery)
	setFixtureIssuance(t, ctx, recovery, false)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		setFixtureIssuance(t, cleanup, recovery, true)
	})
	source := seedWebhookSource(t, ctx, api, scope, app)
	ref := scope.Ref()
	head := ports.GitHubHeadObservation{
		Organization: ref.OrganizationID, Delivery: work.ID{51},
		Revision: ports.SourceRevision{Source: ports.SourceConnectionRef(source), Ref: "refs/heads/main", Commit: strings.Repeat("1", 40)},
	}
	delivery := ports.GitHubDelivery{HookID: source, DeliveryID: head.Delivery, Event: "push",
		Body: []byte(`{"fixture":true}`), Signature: "sha256=" + strings.Repeat("1", 64)}
	checkWebhookRejectedRoles(t, ctx, api, worker, ref, delivery)
	forged := delivery
	forged.Body = make([]byte, 1<<20)
	_, err := api.ReceiveGitHub(ctx, ref.InstallationID, forged, func(_ context.Context, input ports.GitHubVerification) (bool, error) {
		return input.Organization == ref.OrganizationID && len(input.Delivery.Body) < 1<<20, nil
	})
	wantError(t, err, errcode.AUTH002)
	for _, want := range []bool{true, false} {
		added, err := api.ReceiveGitHub(ctx, ref.InstallationID, delivery, acceptWebhookFixture)
		requirePlanSQL(t, err)
		if added != want {
			t.Fatalf("원문 접수 중복 결과: %v", added)
		}
	}
	system, err := model.NewSubject(model.SubjectID{52}, model.SubjectSystem)
	requireOK(t, err)
	ids := id.Random{}
	accept := api.GitHubBuildIntake(ids)
	head.Fence = openFixtureLookup(t, ctx, api, ref, system, head).Number
	checkWebhookIntakeRollback(t, ctx, api, ref, system, head, ids)
	verify := func(ctx context.Context, row ports.QueuedGitHubDelivery, duplicate func(context.Context) (bool, error)) (bool, error) {
		if row.Source != source {
			return false, nil
		}
		if row.Delivery.DeliveryID != delivery.DeliveryID || string(row.Delivery.Body) != string(delivery.Body) {
			return false, errors.New("저장된 원문 또는 출처 불일치")
		}
		replay, err := duplicate(ctx)
		if err != nil || replay {
			return false, errors.Join(err, errors.New("첫 전달이 중복으로 표시됨"))
		}
		result, err := api.AdmitGitHubHead(ctx, ref.InstallationID, system, head, ids, accept)
		return result.Accepted, err
	}
	headUnavailable := errors.New("fixture head temporarily unavailable")
	wantError(t, worker.ProcessGitHubBatches(ctx, func(_ context.Context, row ports.QueuedGitHubDelivery,
		_ func(context.Context) (bool, error)) (bool, error) {
		if row.Source == source {
			return false, headUnavailable
		}
		return false, nil
	}), headUnavailable)
	requirePlanSQL(t, worker.ProcessGitHubBatches(ctx, verify))
	finish := func() {
		requirePlanSQL(t, worker.inWorkerTx(ctx, ref.OrganizationID, func(tx pgx.Tx, _ *sqlgen.Queries) error {
			_, err := tx.Exec(ctx, `UPDATE operations SET phase='Succeeded', finished_at=clock_timestamp()
WHERE org_id=$1 AND subject_id=$2 AND authority='github-trigger' AND phase='Queued'`,
				postgresID(ref.OrganizationID), postgresID(app))
			return err
		}))
	}
	finish()
	head.Fence = openFixtureLookup(t, ctx, api, ref, system, head).Number
	checkBlockedHead(t, ctx, api, recovery, ref, system, head, ids, accept)
	head.Delivery = work.ID{53}
	replayed, err := api.AdmitGitHubHead(ctx, ref.InstallationID, system, head, ids, func(context.Context,
		ports.TenantTx, ports.GitHubHeadObservation, ports.ID) error {
		return errors.New("같은 head가 새 전이로 다시 수락됨")
	})
	requirePlanSQL(t, err)
	if replayed.Admitted || !replayed.Accepted {
		t.Fatal("같은 head가 새 빌드 작업을 만듦")
	}
	delivery.DeliveryID = head.Delivery
	_, err = api.ReceiveGitHub(ctx, ref.InstallationID, delivery, acceptWebhookFixture)
	requirePlanSQL(t, err)
	_, err = worker.ProcessGitHubDelivery(ctx, ref.OrganizationID, func(ctx context.Context, _ ports.QueuedGitHubDelivery,
		duplicate func(context.Context) (bool, error)) (bool, error) {
		repeat, err := duplicate(ctx)
		if err == nil && !repeat {
			return false, errors.New("새 전달 ID의 같은 본문을 재접수함")
		}
		return false, err
	})
	requirePlanSQL(t, err)
	requirePlanSQL(t, worker.RetainGitHubDeliveries(ctx))
	checkGitHubTransitions(t, ctx, api, ref, system, head, ids, accept, finish)
	checkWebhookAccepted(t, ctx, worker, ref.OrganizationID, work.ID(system.ID()), 3)
}

func acceptWebhookFixture(context.Context, ports.GitHubVerification) (bool, error) { return true, nil }

type interruptedIDs struct {
	remaining int
	failure   error
}

func (source *interruptedIDs) New() (work.ID, error) {
	if source.remaining == 0 {
		return work.ID{}, source.failure
	}
	source.remaining--
	return (id.Random{}).New()
}

func checkWebhookIntakeRollback(t *testing.T, ctx context.Context, api *Store, ref model.ScopeRef,
	actor ports.Principal, head ports.GitHubHeadObservation, ids ports.IDSource) {
	t.Helper()
	failure := errors.New("fixture interrupted before build admission")
	for available := range 3 {
		buildIDs := &interruptedIDs{remaining: available, failure: failure}
		added, err := api.AdmitGitHubHead(ctx, ref.InstallationID, actor, head, ids, api.GitHubBuildIntake(buildIDs))
		wantError(t, err, failure)
		if added.Admitted || added.Accepted {
			t.Fatal("failed build admission consumed the GitHub head")
		}
	}
}

func checkWebhookRejectedRoles(t *testing.T, ctx context.Context, api, worker *Store, ref model.ScopeRef, delivery ports.GitHubDelivery) {
	t.Helper()
	_, err := worker.ReceiveGitHub(ctx, ref.InstallationID, delivery, acceptWebhookFixture)
	wantError(t, err, errcode.REQ001)
	_, err = api.ReceiveGitHub(ctx, work.ID{101}, delivery, acceptWebhookFixture)
	wantError(t, err, errcode.RES001)
	missing := delivery
	missing.HookID = work.ID{102}
	_, err = api.ReceiveGitHub(ctx, ref.InstallationID, missing, acceptWebhookFixture)
	wantError(t, err, errcode.RES001)
	wantError(t, worker.ProcessGitHubBatches(ctx, nil), ErrTenantScope)
}

func checkBlockedHead(t *testing.T, ctx context.Context, api, recovery *Store, ref model.ScopeRef, actor ports.Principal,
	head ports.GitHubHeadObservation, ids ports.IDSource, intake AdmitGitHubWork) {
	t.Helper()
	head.Revision.Commit = strings.Repeat("2", 40)
	invalid := head
	invalid.Revision.Commit = strings.Repeat("0", 40)
	_, err := api.AdmitGitHubHead(ctx, ref.InstallationID, actor, invalid, ids, intake)
	wantError(t, err, errcode.REQ006)
	invalid = head
	invalid.Organization = work.ID{}
	_, err = api.AdmitGitHubHead(ctx, ref.InstallationID, actor, invalid, ids, intake)
	wantError(t, err, errcode.RES001)
	wrongRef := head
	wrongRef.Revision.Ref = "refs/heads/unapproved"
	admitted, err := api.AdmitGitHubHead(ctx, ref.InstallationID, actor, wrongRef, ids, intake)
	requirePlanSQL(t, err)
	if admitted.Admitted || admitted.Accepted {
		t.Fatal("승인되지 않은 Git 참조 접수")
	}
	setFixtureIssuance(t, ctx, recovery, true)
	admitted, err = api.AdmitGitHubHead(ctx, ref.InstallationID, actor, head, ids, intake)
	wantError(t, err, errcode.RUN002)
	if admitted.Admitted || admitted.Accepted {
		t.Fatal("발급 잠금 상태에서 빌드 작업 접수")
	}
	setFixtureIssuance(t, ctx, recovery, false)
}

func seedWebhookSource(t *testing.T, ctx context.Context, api *Store, scope model.TenantScope, app work.ID) work.ID {
	t.Helper()
	source := work.ID{54}
	err := api.inTx(ctx, pgx.TxOptions{}, func(tx pgx.Tx) error {
		ref := scope.Ref()
		org := postgresID(ref.OrganizationID)
		q := sqlgen.New(tx)
		if err := q.SetTenantScope(ctx, sqlgen.SetTenantScopeParams{
			OrgID: org, SubjectID: postgresID(work.ID(scope.Subject().ID())),
		}); err != nil {
			return err
		}
		for index, purpose := range []string{"source-key", "webhook"} {
			refID, versionID := postgresID(work.ID{56, byte(index)}), postgresID(work.ID{57, byte(index)})
			if _, err := tx.Exec(ctx, `
				INSERT INTO secret_refs (org_id, id, project_id, environment_id, secret_key, delivery_mode)
				VALUES ($1,$2,$3,$4,$5,'file')
			`, org, refID, postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), "R4D_"+strings.ReplaceAll(strings.ToUpper(purpose), "-", "_")); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO secret_versions (org_id, secret_id, id, version_no, purpose) VALUES ($1,$2,$3,1,$4)",
				org, refID, versionID, purpose); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO source_connections (org_id,id,name,github_app_id,github_installation_id,repository_id,
				approved_branch, private_key_version_id, webhook_secret_version_id)
			VALUES ($1,$2,'r4d-source','11','12','13','main',$3,$4)
		`, org, postgresID(source), postgresID(work.ID{57, 0}), postgresID(work.ID{57, 1})); err != nil {
			return err
		}
		if err := q.BindObjectIndex(ctx, postgresID(source)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO source_hook_index (hook_id,org_id,source_id) VALUES ($1,$2,$3)",
			postgresID(source), org, postgresID(source)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE applications SET source_id = $1 WHERE org_id = $2 AND id = $3",
			postgresID(source), org, postgresID(app))
		return err
	})
	requirePlanSQL(t, err)
	return source
}

func openFixtureLookup(t *testing.T, ctx context.Context, api *Store, ref model.ScopeRef, actor ports.Principal,
	head ports.GitHubHeadObservation) ports.GitHubLookupFence {
	t.Helper()
	fence, err := api.BeginGitHubLookup(ctx, ref.InstallationID, actor, ports.GitHubLookupKey{
		Organization: head.Organization, Source: head.Revision.Source, Ref: head.Revision.Ref,
	})
	requirePlanSQL(t, err)
	if fence.Number == 0 || fence.ExpiresAt.IsZero() {
		t.Fatal("fixture did not acquire a lookup fence")
	}
	return fence
}

func checkGitHubTransitions(t *testing.T, ctx context.Context, api *Store, ref model.ScopeRef, actor ports.Principal,
	initial ports.GitHubHeadObservation, ids ports.IDSource, accept AdmitGitHubWork, finish func()) {
	t.Helper()
	admit := func(head ports.GitHubHeadObservation) ports.GitHubLookupResult {
		t.Helper()
		result, err := api.AdmitGitHubHead(ctx, ref.InstallationID, actor, head, ids, accept)
		requirePlanSQL(t, err)
		return result
	}
	// The second signal arrives before the first provider read completes.
	// It must not read the older A while the first lookup is reading B.
	head := initial
	head.Fence = openFixtureLookup(t, ctx, api, ref, actor, initial).Number
	head.Revision.Commit, head.ETag, head.Delivery = strings.Repeat("2", 40), `"B"`, work.ID{60}
	busy, err := api.BeginGitHubLookup(ctx, ref.InstallationID, actor, ports.GitHubLookupKey{
		Organization: head.Organization, Source: head.Revision.Source, Ref: head.Revision.Ref,
	})
	requirePlanSQL(t, err)
	if busy.Number != 0 {
		t.Fatal("concurrent signal acquired a second live fence")
	}
	first := admit(head)
	if !first.Admitted || first.Next.Number != head.Fence+1 || first.Next.ETag != head.ETag {
		t.Fatalf("a single immediate recheck was not reserved: %+v", first)
	}
	late := initial
	late.Fence, late.ETag = head.Fence, `"stale-A"`
	if result := admit(late); result.Accepted {
		t.Fatal("late response for the previous fence replaced the current head or ETag")
	}

	unchanged := head
	unchanged.Fence, unchanged.Revision.Commit = first.Next.Number, ""
	unchanged.NotModified = true
	if result := admit(unchanged); !result.Accepted || result.Admitted || result.Next.Number != 0 {
		t.Fatalf("304 created a transition or an extra recheck: %+v", result)
	}
	checkExpiredGitHubLookup(t, ctx, api, ref, actor, head, admit)
	finish()

	back := initial
	fence := openFixtureLookup(t, ctx, api, ref, actor, initial)
	if fence.ETag != head.ETag {
		t.Fatalf("discarded provider response changed accepted ETag to %q", fence.ETag)
	}
	back.Fence, back.ETag = fence.Number, `"A again"`
	if result := admit(back); !result.Admitted {
		t.Fatal("A → B → A did not create a new third transition")
	}
}

func checkExpiredGitHubLookup(t *testing.T, ctx context.Context, api *Store, ref model.ScopeRef, actor ports.Principal,
	head ports.GitHubHeadObservation, admit func(ports.GitHubHeadObservation) ports.GitHubLookupResult) {
	t.Helper()
	expired := openFixtureLookup(t, ctx, api, ref, actor, head)
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: ref.InstallationID, OrganizationID: ref.OrganizationID,
	})
	requireOK(t, err)
	requirePlanSQL(t, api.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		_, err := tx.(*tenantTx).raw.Exec(ctx, `UPDATE trigger_observation_heads SET lookup_expires_at=clock_timestamp()-interval '1 second'
WHERE org_id=$1 AND source_id=$2 AND source_ref=$3`, postgresID(ref.OrganizationID), postgresID(work.ID(head.Revision.Source)), head.Revision.Ref)
		return err
	}))
	head.Fence, head.ETag = expired.Number, `"expired"`
	if result := admit(head); result.Accepted {
		t.Fatal("expired response accepted before takeover")
	}
	takeover := openFixtureLookup(t, ctx, api, ref, actor, head)
	if takeover.Number != expired.Number+1 || takeover.ETag == head.ETag {
		t.Fatalf("takeover did not replace the expired fence: %+v", takeover)
	}
	if result := admit(head); result.Accepted {
		t.Fatal("expired response accepted after takeover")
	}
	head.Fence, head.ETag = takeover.Number, takeover.ETag
	if result := admit(head); !result.Accepted || result.Admitted {
		t.Fatal("same-SHA 200 under the new fence did not preserve the transition")
	}
}

func checkWebhookAccepted(t *testing.T, ctx context.Context, worker *Store, org, actor work.ID, want int) {
	t.Helper()
	process := func(ctx context.Context) error {
		return worker.inWorkerTx(ctx, org, func(tx pgx.Tx, _ *sqlgen.Queries) error {
			var count int
			err := tx.QueryRow(ctx, `
				SELECT count(*) FROM operations o
				WHERE o.org_id = $1 AND o.actor_id = $2 AND o.authority = 'github-trigger'
			`, postgresID(org), postgresID(actor)).Scan(&count)
			if err != nil {
				return err
			}
			if count != want {
				return errors.New("웹훅 작업 수가 관측 전이 수와 다름")
			}
			_, err = tx.Exec(ctx, `
				DELETE FROM outbox USING operations o
				WHERE outbox.org_id = o.org_id AND outbox.operation_id = o.id
				 AND o.org_id = $1 AND o.actor_id = $2 AND o.authority = 'github-trigger'
			`, postgresID(org), postgresID(actor))
			return err
		})
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	requirePlanSQL(t, process(cleanup))
	t.Log("PostgreSQL 웹훅: 원문 1회 저장, 같은 본문 및 웹훅·폴링 경합, 관측 전이 A→B→A와 오래된 head 거부")
}
