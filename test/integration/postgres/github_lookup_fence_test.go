//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGitHubLookupFencePostgres(t *testing.T) {
	ctx, dsn := testkit.Postgres(t)
	admin := connect(t, ctx, dsn)
	dsns := provision(t, ctx, admin, dsn)
	migrations, err := filepath.Abs("../../../db/migrations")
	require(t, err)
	env := migrationEnv(t, dsns["migrator"], "codename_migrator")
	run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", env, "-dir", migrations, "-table", "codename_migrations.goose_db_version", "up")

	store, err := postgres.Open(ctx, dsns["api"], postgres.API, 3)
	require(t, err)
	defer store.Close()
	installation, org, source := newFixtureID(t), newFixtureID(t), newFixtureID(t)
	seed := func(query string, args ...any) {
		t.Helper()
		_, err := admin.Exec(ctx, query, args...)
		require(t, err)
	}
	seed("INSERT INTO codename.installations(id,access_profile,isolation_profile,management_origin) VALUES ($1,'local','standard','http://127.0.0.1:8080')", installation.String())
	seed("INSERT INTO codename.organizations(id,installation_id,name) VALUES ($1,$2,'lookup-fence')", org.String(), installation.String())
	sourceKey, webhookKey := newFixtureID(t), newFixtureID(t)
	for i, version := range []work.ID{sourceKey, webhookKey} {
		ref := newFixtureID(t)
		seed("INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,$3,'file')",
			org.String(), ref.String(), []string{"SOURCE_KEY", "WEBHOOK_KEY"}[i])
		seed("INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,$4)",
			org.String(), ref.String(), version.String(), []string{"source-key", "webhook"}[i])
	}
	seed(`INSERT INTO codename.source_connections(org_id,id,name,github_app_id,github_installation_id,repository_id,
approved_branch,private_key_version_id,webhook_secret_version_id) VALUES ($1,$2,'lookup','1','2','3','main',$3,$4)`,
		org.String(), source.String(), sourceKey.String(), webhookKey.String())
	t.Run("CanonicalLookupChecks", func(t *testing.T) {
		checkLookupFenceConstraints(t, ctx, admin, org, source)
	})
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	key := ports.GitHubLookupKey{Organization: org, Source: ports.SourceConnectionRef(source), Ref: "refs/heads/main"}
	fixture := gitHubFenceFixture{store: store, installation: installation, actor: actor, key: key}
	fixture.checkFenceOrder(t, ctx, func() {
		seed("UPDATE codename.trigger_observation_heads SET lookup_expires_at=clock_timestamp()-interval '1 second' WHERE org_id=$1 AND source_id=$2",
			org.String(), source.String())
	})
	var trace []string
	require(t, admin.QueryRow(ctx, `SELECT array_agg(left(observed_sha,1) ORDER BY transition_no)
FROM codename.trigger_observations WHERE org_id=$1 AND source_id=$2`, org.String(), source.String()).Scan(&trace))
	if strings.Join(trace, "") != "aba" {
		t.Fatalf("accepted transitions = %v", trace)
	}
	t.Run("LegacyCatalogAndDownAfterRepeatedSHA", func(t *testing.T) {
		checkLegacyFenceCatalog(t, ctx, admin, env, migrations, org, source)
	})
}

func checkLookupFenceConstraints(t *testing.T, ctx context.Context, db *pgx.Conn, org, source work.ID) {
	t.Helper()
	for _, input := range []struct {
		name, columns, values string
	}{
		{"trigger_observation_heads_source_ref_check", "source_ref", "repeat('a', 256)"},
		{"trigger_head_etag_observed", "source_ref, accepted_etag", "'refs/heads/main', 'etag'"},
		{"trigger_head_fence_active", "source_ref, lookup_expires_at", "'refs/heads/main', now()"},
	} {
		_, err := db.Exec(ctx, "INSERT INTO codename.trigger_observation_heads (org_id, source_id, "+input.columns+
			") VALUES ($1, $2, "+input.values+")", org.String(), source.String())
		var constraint *pgconn.PgError
		if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != input.name {
			t.Fatalf("constraint %s: %v", input.name, err)
		}
	}
}

func checkLegacyFenceCatalog(t *testing.T, ctx context.Context, db *pgx.Conn, env, migrations string, org, source work.ID) {
	t.Helper()
	migrate := func(command, version string) {
		run(t, ctx, os.Getenv("CN_TEST_GOOSE"), "-env", env, "-dir", migrations,
			"-table", "codename_migrations.goose_db_version", command, version)
	}
	catalog := func() string {
		var result string
		require(t, db.QueryRow(ctx, `SELECT string_agg(entry, ',' ORDER BY entry) FROM (
SELECT conname || ':' || pg_get_constraintdef(oid) AS entry FROM pg_constraint
WHERE conrelid IN ('codename.trigger_observation_heads'::regclass,'codename.trigger_observations'::regclass)
UNION ALL SELECT polname || ':' || polroles::text FROM pg_policy WHERE polrelid='codename.trigger_observation_heads'::regclass
) object`).Scan(&result))
		return result
	}
	fresh := catalog()
	migrate("down-to", "57")
	_, err := db.Exec(ctx, `ALTER TABLE codename.trigger_observations RENAME CONSTRAINT
trigger_observations_org_id_source_id_source_ref_transition_key TO trigger_observation_transition;
ALTER TABLE codename.trigger_observation_heads ADD CHECK (length(source_ref) BETWEEN 1 AND 255);
ALTER POLICY tenant_scope ON codename.trigger_observation_heads TO codename_api`)
	require(t, err)
	migrate("up-to", "58")
	if got := catalog(); got != fresh {
		t.Fatalf("legacy transition catalog differs after reconciliation: %s / %s", got, fresh)
	}
	migrate("down-to", "5")
	var trace []string
	require(t, db.QueryRow(ctx, `SELECT array_agg(left(observed_sha,1) ORDER BY transition_no)
FROM codename.trigger_observations WHERE org_id=$1 AND source_id=$2`, org.String(), source.String()).Scan(&trace))
	if strings.Join(trace, "") != "aba" {
		t.Fatalf("downgrade discarded repeated observations: %v", trace)
	}
}

type gitHubFenceFixture struct {
	store        *postgres.Store
	installation work.ID
	actor        ports.Principal
	key          ports.GitHubLookupKey
}

func (f gitHubFenceFixture) checkFenceOrder(t *testing.T, ctx context.Context, expire func()) {
	t.Helper()
	begin := func() ports.GitHubLookupFence {
		t.Helper()
		fence, err := f.store.BeginGitHubLookup(ctx, f.installation, f.actor, f.key)
		require(t, err)
		return fence
	}
	complete := func(fence ports.GitHubLookupFence, sha, tag string, unchanged bool) ports.GitHubLookupResult {
		t.Helper()
		result, err := f.store.AdmitGitHubHead(ctx, f.installation, f.actor, ports.GitHubHeadObservation{
			Organization: f.key.Organization, Fence: fence.Number, ETag: tag, NotModified: unchanged,
			Revision: ports.SourceRevision{Source: f.key.Source, Ref: f.key.Ref, Commit: sha},
		}, id.Random{}, func(context.Context, ports.TenantTx, ports.GitHubHeadObservation, ports.ID) error { return nil })
		require(t, err)
		return result
	}
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	if result := complete(begin(), a, `"A"`, false); !result.Admitted {
		t.Fatal("initial A was not admitted")
	}
	first := begin()
	if busy := begin(); busy.Number != 0 {
		t.Fatal("a concurrent signal opened a second live lookup")
	}
	bResult := complete(first, b, `"B"`, false)
	if !bResult.Admitted || bResult.Next.Number != first.Number+1 || bResult.Next.ETag != `"B"` {
		t.Fatalf("a pending signal did not get exactly one lookup of the accepted head: %+v", bResult)
	}
	if complete(first, a, `"late-A"`, false).Accepted {
		t.Fatal("late response for the previous fence changed the accepted head")
	}
	if result := complete(bResult.Next, "", `"B"`, true); !result.Accepted || result.Admitted || result.Next.Number != 0 {
		t.Fatalf("304 changed the transition or requested another lookup: %+v", result)
	}

	expired := begin()
	expire()
	if complete(expired, a, `"expired-A"`, false).Accepted {
		t.Fatal("expired response was accepted before takeover")
	}
	successor := begin()
	if successor.Number != expired.Number+1 || successor.ETag != `"B"` {
		t.Fatalf("takeover inherited a discarded ETag: %+v", successor)
	}
	if complete(expired, a, `"expired-A"`, false).Accepted {
		t.Fatal("expired response was accepted after takeover")
	}
	if result := complete(successor, b, `"B again"`, false); !result.Accepted || result.Admitted {
		t.Fatalf("same-SHA 200 changed the transition: %+v", result)
	}
	if latest := begin(); latest.ETag != `"B again"` || !complete(latest, a, `"A again"`, false).Admitted {
		t.Fatal("last accepted ETag was lost or A → B → A did not create the third transition")
	}
}
