//go:build integration

package postgres_test

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/plans/deploy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (f deploymentSupplyFixture) checkDeferredGitHubHead(t *testing.T, store *postgres.Store) {
	org, install := f.scope.Ref().OrganizationID, f.scope.Ref().InstallationID
	idle := newFixtureID(t)
	f.exec(t, `INSERT INTO codename.applications (org_id,project_id,environment_id,id,name,spec_digest,spec,source_id,registry_id)
SELECT org_id,project_id,environment_id,$3,'deferred-idle',spec_digest,spec,source_id,registry_id
FROM codename.applications WHERE org_id=$1 AND id=$2`, org, f.app, idle)
	key := ports.GitHubLookupKey{Organization: org, Source: ports.SourceConnectionRef(f.source), Ref: "refs/heads/main"}
	lookup := func(char string, changed bool) {
		t.Helper()
		fence, err := store.BeginGitHubLookup(f.ctx, install, f.actor, key)
		require(t, err)
		result, err := store.AdmitGitHubBuildHead(f.ctx, install, f.actor, ports.GitHubHeadObservation{
			Organization: org, Fence: fence.Number,
			Revision: ports.SourceRevision{Source: key.Source, Ref: key.Ref, Commit: strings.Repeat(char, 40)},
		}, id.Random{}, false)
		require(t, err)
		if !result.Accepted || result.Admitted != changed {
			t.Fatalf("lookup %s accepted=%t, admitted=%t", char, result.Accepted, result.Admitted)
		}
	}
	operations := func(app work.ID, char string, want int) work.ID {
		t.Helper()
		var count int
		var operation string
		require(t, f.admin.QueryRow(f.ctx, `SELECT count(*),coalesce(min(o.id::text),'') FROM codename.operations o
JOIN codename.trigger_observations t ON (o.org_id,o.trigger_ref)=(t.org_id,t.id)
WHERE (o.org_id,o.subject_id,t.observed_sha)=($1,$2,$3)`, org, app, strings.Repeat(char, 40)).Scan(&count, &operation))
		if count != want {
			t.Fatalf("app %s accepted %d operations for %s, want %d", app, count, char, want)
		}
		if count == 0 {
			return work.ID{}
		}
		result, err := work.ParseID(operation)
		require(t, err)
		return result
	}
	audit := func(action, char string, blocker work.ID) {
		t.Helper()
		var count int
		require(t, f.admin.QueryRow(f.ctx, `SELECT count(*) FROM codename.audit_events a
JOIN codename.trigger_observations t ON (a.org_id,a.request_id)=(t.org_id,t.id)
WHERE (a.org_id,a.action,t.observed_sha)=($1,$2,$3) AND a.safe_fields->>'applicationRef'=$4
  AND a.safe_fields->>'blockingOperationRef'=$5 AND a.safe_fields->>'transitionNo'=t.transition_no::text`,
			org, action, strings.Repeat(char, 40), f.app.String(), blocker.String()).Scan(&count))
		if count != 1 {
			t.Fatalf("transition %s had %d %s audit rows", char, count, action)
		}
	}
	finish := func(operation work.ID) {
		finishFixtureRelease(t, f.ctx, f.admin, org, operation, model.OperationSucceeded)
	}
	lookup("a", true)
	blocker := operations(f.app, "a", 1)
	finish(operations(idle, "a", 1))
	lookup("b", true)
	operations(f.app, "b", 0)
	audit("trigger.deferred", "b", blocker)
	finish(operations(idle, "b", 1))
	lookup("c", true)
	operations(f.app, "c", 0)
	audit("trigger.superseded", "b", blocker)
	audit("trigger.deferred", "c", blocker)
	finish(operations(idle, "c", 1))
	finish(blocker)
	lookup("c", false)
	operations(f.app, "b", 0)
	finish(operations(f.app, "c", 1))
	lookup("c", false)
	operations(f.app, "c", 1)

	lookup("d", true)
	blocker = operations(f.app, "d", 1)
	finish(operations(idle, "d", 1))
	lookup("e", true)
	finish(blocker)
	finish(operations(idle, "e", 1))
	// An accepted human deployment supersedes a deferred trigger even if it has finished by the next lookup.
	manual := f.apply(t, deploy.Request{OCI: &deploy.OCIInput{Digest: "sha256:" + (work.Digest{101}).String(), RegistryRef: &f.registry}})
	finish(work.ID(manual.Operation))
	lookup("e", false)
	operations(f.app, "e", 0)
	audit("trigger.superseded", "e", blocker)

	lookup("f", true)
	blocker = operations(f.app, "f", 1)
	finish(operations(idle, "f", 1))
	lookup("7", true)
	finish(blocker)
	finish(operations(idle, "7", 1))
	// The REST suite accepted this rollback. Move its admission after the deferred push in the fixture.
	var rollback work.ID
	require(t, f.admin.QueryRow(f.ctx, `UPDATE codename.operations SET created_at=clock_timestamp()
WHERE id=(SELECT id FROM codename.operations WHERE (org_id,subject_id,action)=($1,$2,'planReleaseRollback')
    AND phase='Succeeded' ORDER BY created_at DESC,id LIMIT 1) AND org_id=$1 RETURNING id::text`,
		org, f.app).Scan((*stringID)(&rollback)))
	lookup("7", false)
	operations(f.app, "7", 0)
	audit("trigger.superseded", "7", blocker)
}
