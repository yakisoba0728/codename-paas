//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	registryapi "github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestRegistryCollectionPostgres(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	root, err := filepath.Abs("../../..")
	require(t, err)
	checkRoundTrip(t, ctx, admin, root, dsns)
	checkRegistry(t, ctx, admin)
	seed := func(query string, args ...any) {
		t.Helper()
		_, err := admin.Exec(ctx, query, args...)
		require(t, err)
	}
	installation, org, project, env := newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	app, otherApp, registry := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	seed("INSERT INTO codename.installations(id,access_profile,isolation_profile,management_origin) VALUES ($1,'local','standard','http://127.0.0.1:8080')", installation.String())
	seed("INSERT INTO codename.organizations(id,installation_id,name) VALUES ($1,$2,'registry-gc')", org.String(), installation.String())
	seed("INSERT INTO codename.projects(org_id,id,name) VALUES ($1,$2,'gc')", org.String(), project.String())
	seed("INSERT INTO codename.environments(org_id,project_id,id,name) VALUES ($1,$2,$3,'gc')", org.String(), project.String(), env.String())
	const origin, repository = "https://registry.example.test", "fixture/gc"
	seed("INSERT INTO codename.registry_accounts(org_id,id,name,origin,repository) VALUES ($1,$2,'gc',$3,$4)", org.String(), registry.String(), origin, repository)
	for i, id := range []work.ID{app, otherApp} {
		seed("INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,registry_id,spec_digest,spec) VALUES ($1,$2,$3,$4,$5,$6,sha256('spec'),'{}')",
			org.String(), project.String(), env.String(), id.String(), []string{"first", "second"}[i], registry.String())
	}
	const insert = `INSERT INTO codename.artifact_submissions(org_id, project_id, environment_id, application_id, id, registry_id, digest, platforms, created_at, protected_until)
VALUES ($1,$2,$3,$4,gen_random_uuid(),$5,$6,ARRAY['linux/amd64'],now()-interval '2 days',$7)`
	remove, protect := work.Digest{1}, work.Digest{2}
	seed(insert, org.String(), project.String(), env.String(), app.String(), registry.String(), remove[:], nil)
	seed(insert, org.String(), project.String(), env.String(), app.String(), registry.String(), protect[:], time.Now().Add(time.Hour))

	t.Run("WorkerCannotDeleteLiveArtifacts", func(t *testing.T) {
		conn := connect(t, ctx, dsns["worker"])
		tx, err := conn.Begin(ctx)
		require(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_worker")
		require(t, err)
		_, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", org.String())
		require(t, err)
		deleted, err := tx.Exec(ctx, "DELETE FROM codename.artifact_submissions WHERE org_id=$1", org.String())
		require(t, err)
		if deleted.RowsAffected() != 0 {
			t.Fatalf("worker deleted %d artifacts outside a completed collection", deleted.RowsAffected())
		}
	})

	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 4, time.Minute)
	require(t, err)
	defer worker.Close()
	collection, err := worker.NewRegistryCollection(org, registry, origin+"/"+repository)
	require(t, err)
	candidates, err := collection.Candidates(ctx)
	require(t, err)
	if !slices.Equal(candidates, []work.Digest{remove}) {
		t.Fatalf("candidates = %v", candidates)
	}
	// An independent reference can arrive after listing a candidate.
	seed("UPDATE codename.artifact_submissions SET protected_until=now()+interval '1 hour' WHERE org_id=$1 AND digest=$2", org.String(), remove[:])
	expectCode(t, collection.WithDigest(ctx, remove, func(context.Context) error {
		t.Error("deletion called despite new protection")
		return nil
	}), errcode.RES002)
	seed("UPDATE codename.artifact_submissions SET protected_until=NULL WHERE org_id=$1 AND digest=$2", org.String(), remove[:])

	client, err := registryapi.New(origin, repository, func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error) {
		return http.StatusForbidden, nil, nil, nil
	})
	require(t, err)
	err = collection.WithDigest(ctx, remove, func(ctx context.Context) error {
		return (registryapi.Deleter{Client: client}).Delete(ctx, remove)
	})
	var refusal *registryapi.DeleteResponseError
	if !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden {
		t.Fatalf("수집 중 레지스트리 거부 응답: %v", err)
	}
	var claimed bool
	require(t, admin.QueryRow(ctx, `SELECT EXISTS (SELECT FROM codename.registry_collection_claims
WHERE org_id=$1 AND registry_id=$2 AND digest=$3 AND deleted_at IS NULL)`, org.String(), registry.String(), remove[:]).Scan(&claimed))
	if !claimed {
		t.Fatal("레지스트리 삭제 거부 뒤 예약이 사라짐")
	}

	lost := errors.New("registry reply lost")
	err = collection.WithDigest(ctx, remove, func(context.Context) error { return lost })
	if !errors.Is(err, lost) {
		t.Fatalf("lost deletion reply = %v", err)
	}
	api := connect(t, ctx, dsns["api"])
	tx, err := api.Begin(ctx)
	require(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_api")
	require(t, err)
	_, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", org.String())
	require(t, err)
	_, err = tx.Exec(ctx, `INSERT INTO codename.artifact_submissions(org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ($1,$2,$3,$4,gen_random_uuid(),$5,$6,ARRAY['linux/amd64'])`, org.String(), project.String(), env.String(), otherApp.String(), registry.String(), remove[:])
	var conflict *pgconn.PgError
	if !errors.As(err, &conflict) || conflict.Code != "23514" {
		t.Fatalf("reservation allowed a new reference or failed for the wrong reason: %v", err)
	}
	require(t, tx.Rollback(ctx))

	calls := 0
	for range 2 {
		require(t, collection.WithDigest(ctx, remove, func(context.Context) error { calls++; return nil }))
	}
	if calls != 1 {
		t.Fatalf("registry deletion calls after transient error = %d", calls)
	}
	candidates, err = collection.Candidates(ctx)
	require(t, err)
	if len(candidates) != 0 {
		t.Fatalf("collected manifest was listed again: %v", candidates)
	}
	t.Run("ResubmitCollectedDigest", func(t *testing.T) {
		tx, err := api.Begin(ctx)
		require(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_api")
		require(t, err)
		_, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", org.String())
		require(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO codename.artifact_submissions(org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ($1,$2,$3,$4,gen_random_uuid(),$5,$6,ARRAY['linux/amd64'])`, org.String(), project.String(), env.String(), app.String(), registry.String(), remove[:])
		require(t, err)
		require(t, tx.Commit(ctx))

		candidates, err := collection.Candidates(ctx)
		require(t, err)
		if len(candidates) != 0 {
			t.Fatalf("new submission immediately eligible for collection: %v", candidates)
		}
		seed("UPDATE codename.artifact_submissions SET created_at=now()-interval '2 days' WHERE org_id=$1 AND digest=$2", org.String(), remove[:])
		candidates, err = collection.Candidates(ctx)
		require(t, err)
		if !slices.Equal(candidates, []work.Digest{remove}) {
			t.Fatalf("new submission never becomes eligible for collection: %v", candidates)
		}
		require(t, collection.WithDigest(ctx, remove, func(context.Context) error { calls++; return nil }))
		if calls != 2 {
			t.Fatalf("registry deletion calls after resubmission = %d", calls)
		}
	})
	t.Run("SharedDigest", func(t *testing.T) {
		shared, next := work.Digest{3}, work.Digest{4}
		for _, id := range []work.ID{app, otherApp} {
			seed(insert, org.String(), project.String(), env.String(), id.String(), registry.String(), shared[:], nil)
		}
		seed(insert, org.String(), project.String(), env.String(), app.String(), registry.String(), next[:], nil)
		state := func(digest work.Digest) (rows int, reserved bool) {
			t.Helper()
			require(t, admin.QueryRow(ctx, `SELECT
(SELECT count(*) FROM codename.artifact_submissions WHERE org_id=$1 AND registry_id=$2 AND digest=$3),
EXISTS (SELECT FROM codename.registry_collection_claims WHERE org_id=$1 AND registry_id=$2 AND digest=$3 AND deleted_at IS NULL)`,
				org.String(), registry.String(), digest[:]).Scan(&rows, &reserved))
			return rows, reserved
		}

		// A manifest whose rows the worker cannot remove stays reserved.
		seed("CREATE POLICY test_keep_artifacts ON codename.artifact_submissions AS RESTRICTIVE FOR DELETE TO codename_worker USING (false)")
		err := collection.WithDigest(ctx, shared, func(context.Context) error { return nil })
		seed("DROP POLICY test_keep_artifacts ON codename.artifact_submissions")
		if rows, reserved := state(shared); !errors.Is(err, postgres.ErrNotFound) || rows != 2 || !reserved {
			t.Fatalf("collection without removable rows: %v, %d rows, reserved %t", err, rows, reserved)
		}

		for range 2 {
			candidates, err := collection.Candidates(ctx)
			require(t, err)
			for _, digest := range candidates {
				require(t, collection.WithDigest(ctx, digest, func(context.Context) error { calls++; return nil }))
			}
		}
		if calls != 4 {
			t.Fatalf("registry deletion calls for a shared digest and its successor = %d", calls-2)
		}
		for _, digest := range []work.Digest{shared, next} {
			if rows, reserved := state(digest); rows != 0 || reserved {
				t.Fatalf("collected digest %s kept %d rows, reserved %t", digest, rows, reserved)
			}
		}
		tx, err := api.Begin(ctx)
		require(t, err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, "SET LOCAL ROLE codename_api")
		require(t, err)
		_, err = tx.Exec(ctx, "SELECT set_config('app.org_id',$1,true)", org.String())
		require(t, err)
		_, err = tx.Exec(ctx, `INSERT INTO codename.artifact_submissions(org_id,project_id,environment_id,application_id,id,registry_id,digest,platforms)
VALUES ($1,$2,$3,$4,gen_random_uuid(),$5,$6,ARRAY['linux/amd64'])`, org.String(), project.String(), env.String(), otherApp.String(), registry.String(), shared[:])
		require(t, err)
	})
	mismatch, err := worker.NewRegistryCollection(org, registry, origin+"/other")
	require(t, err)
	_, err = mismatch.Candidates(ctx)
	expectCode(t, err, errcode.RES002)
}
