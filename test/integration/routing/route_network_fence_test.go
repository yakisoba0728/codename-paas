//go:build integration

package routing_test

import (
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRouteNetworkProgressRejectsUnapprovedAndStaleEffects(t *testing.T) {
	db := openRouteDatabase(t, routeCertificates(t), "10.12.0.2")
	db.seedCloudflareRoute()
	input := ports.RouteNetworkInput{Generation: 2, Zone: cfZone, Credential: fixtureRouteCredential(),
		Before: []ports.RouteDNSRecord{{RemoteRef: cfOldRecord, Type: "A", Value: "1.1.1.1", TTL: 2}},
		After:  []ports.RouteDNSRecord{{Type: "CNAME", Value: cfRemote + ".cfargotunnel.com", Proxy: true, TTL: 1}}}
	op := db.applyNetworkRoute("planRouteSet", input)
	store, err := postgres.OpenWorker(db.ctx, db.roles["worker"], routeID(edgeInstall), 2, time.Minute)
	check(t, err)
	t.Cleanup(store.Close)

	key := ports.StepKey{OrganizationID: routeID(edgeOrg), OperationID: ports.OperationID(op.op),
		Step: 1, HolderID: routeID(edgeWorker), TrustGeneration: 1}
	approved := checkApprovedRouteNetworkBinding(t, db, store, key, input)
	api, err := postgres.Open(db.ctx, db.roles["api"], postgres.API, 2)
	check(t, err)
	t.Cleanup(api.Close)
	requireRouteError(t, api.FinalizeRoute(db.ctx, routeID(edgeInstall), approved.Completion), errcode.ROUTE002)
	digest, err := approved.Digest()
	check(t, err)
	check(t, store.EnsureStep(db.ctx, key, digest, ports.ID{}, ports.ID{}))
	fence, err := store.Acquire(db.ctx, key)
	check(t, err)
	checkRejectedRouteNetworkProgress(t, db, store, fence, approved)

	initial := ports.RouteNetworkProgress{}
	prepare := ports.RouteNetworkProgress{Sequence: 1, Phase: "prepare"}
	check(t, store.SaveRouteNetworkProgress(db.ctx, fence, approved, initial, prepare))
	_, err = store.ReadRouteNetworkProgress(db.ctx, fence, approved)
	requireRouteError(t, err, postgres.ErrFenceLost)
	nextFence, err := store.Acquire(db.ctx, key)
	check(t, err)
	persisted, err := store.ReadRouteNetworkProgress(db.ctx, nextFence, approved)
	check(t, err)
	if persisted.Sequence != prepare.Sequence || persisted.Phase != prepare.Phase {
		t.Fatalf("reacquired lease lost its durable transition: %+v", persisted)
	}
	outdated := ports.RouteNetworkProgress{Sequence: 1, Phase: "switch-dns"}
	terminal := ports.RouteNetworkProgress{Sequence: 2, Phase: "held"}
	requireRouteError(t, store.SaveRouteNetworkProgress(db.ctx, nextFence, approved, outdated, terminal), postgres.ErrFenceLost)
	check(t, store.SaveRouteNetworkProgress(db.ctx, nextFence, approved, persisted, terminal))
	assertHeldRouteNetworkProgress(t, db, op)
}

func checkApprovedRouteNetworkBinding(t *testing.T, db *routeDatabase, store *postgres.Store, key ports.StepKey,
	input ports.RouteNetworkInput,
) ports.RouteNetworkWork {
	t.Helper()
	for _, change := range []func(*ports.StepKey){
		func(k *ports.StepKey) { k.TrustGeneration++ },
		func(k *ports.StepKey) { k.Step++ },
	} {
		rejected := key
		change(&rejected)
		_, err := store.RouteNetworkWork(db.ctx, rejected)
		requireRouteError(t, err, errcode.ROUTE002)
	}
	crossTenant := key
	crossTenant.OrganizationID = randomRouteID(t)
	result, err := store.RouteNetworkWork(db.ctx, crossTenant)
	check(t, err)
	if result != nil {
		t.Fatal("worker resolved a route operation from another organization")
	}
	db.exec(db.admin, "UPDATE provider_zones SET zone_name='elsewhere.test' WHERE org_id=$1 AND account_id=$2 AND zone_id=$3", edgeOrg, cfAccount, cfZone)
	_, err = store.RouteNetworkWork(db.ctx, key)
	requireRouteError(t, err, errcode.DNS001)
	db.exec(db.admin, "UPDATE provider_zones SET zone_name='r5b.test' WHERE org_id=$1 AND account_id=$2 AND zone_id=$3", edgeOrg, cfAccount, cfZone)
	rotateApprovedRouteCredential(t, db, store, key)
	approved, err := store.RouteNetworkWork(db.ctx, key)
	check(t, err)
	if approved == nil || !approved.Managed || approved.Input.Credential != input.Credential ||
		approved.Completion.Operation != key.OperationID || approved.From != "edge" || approved.To != "tunnel" {
		t.Fatalf("worker did not resolve the approved DNS source: %+v", approved)
	}
	return *approved
}

func rotateApprovedRouteCredential(t *testing.T, db *routeDatabase, store *postgres.Store, key ports.StepKey) {
	t.Helper()
	newVersion := randomRouteID(t)
	db.exec(db.admin, `INSERT INTO secret_versions (org_id,secret_id,id,version_no,purpose)
		VALUES ($1,$2,$3,2,'provider-cloudflare')`, edgeOrg, cfSecret, newVersion)
	const rotate = "UPDATE provider_accounts SET credential_version_id=$3 WHERE org_id=$1 AND id=$2"
	db.exec(db.admin, rotate, edgeOrg, cfAccount, newVersion)
	_, err := store.RouteNetworkWork(db.ctx, key)
	requireRouteError(t, err, errcode.SECRET001)
	db.exec(db.admin, rotate, edgeOrg, cfAccount, cfCredential)
}

func checkRejectedRouteNetworkProgress(t *testing.T, db *routeDatabase, store *postgres.Store, fence ports.LeaseFence, approved ports.RouteNetworkWork) {
	t.Helper()
	substitution := approved
	substitution.Host = "another.r5b.test"
	_, err := store.ReadRouteNetworkProgress(db.ctx, fence, substitution)
	requireRouteError(t, err, errcode.ROUTE002)
	initial := ports.RouteNetworkProgress{}
	gap := ports.RouteNetworkProgress{Sequence: 2, Phase: "prepare"}
	requireRouteError(t, store.SaveRouteNetworkProgress(db.ctx, fence, approved, initial, gap), errcode.ROUTE002)
	bad := routesDoneWithWrongDNS()
	requireRouteError(t, store.SaveRouteNetworkProgress(db.ctx, fence, approved, initial, bad), errcode.DNS001)
	bad.Phase = "unexpected"
	requireRouteError(t, store.SaveRouteNetworkProgress(db.ctx, fence, approved, initial, bad), errcode.ROUTE002)
	progress, err := store.ReadRouteNetworkProgress(db.ctx, fence, approved)
	check(t, err)
	if progress.Sequence != 0 || progress.Phase != "" {
		t.Fatalf("rejected update persisted an event: %+v", progress)
	}
}

func routesDoneWithWrongDNS() ports.RouteNetworkProgress {
	return ports.RouteNetworkProgress{Sequence: 1, Phase: "done",
		Records: []ports.RouteDNSRecord{{RemoteRef: cfNewRecord, Type: "CNAME", Value: "different.r5b.test", Proxy: true, TTL: 1}}}
}

func assertHeldRouteNetworkProgress(t *testing.T, db *routeDatabase, op acceptedRoute) {
	t.Helper()
	var phase, mode, verdict string
	var observed, events int
	err := db.admin.QueryRow(db.ctx, `SELECT o.phase,r.exposure_mode,r.observed_generation,a.result,
		(SELECT count(*) FROM domain_events e WHERE e.org_id=o.org_id AND e.source='operations/'||o.id::text)
		FROM operations o JOIN routes r ON (r.org_id,r.id)=(o.org_id,o.subject_id)
		JOIN audit_events a ON (a.org_id,a.operation_id)=(o.org_id,o.id)
		WHERE o.org_id=$1 AND o.id=$2 AND a.action='route.network-result'`, edgeOrg, op.op).
		Scan(&phase, &mode, &observed, &verdict, &events)
	check(t, err)
	if phase != "Held" || mode != "edge" || observed != 1 || verdict != "denied" || events != 2 {
		t.Fatalf("held transition changed the published route or audit: %s %s %d %s %d", phase, mode, observed, verdict, events)
	}
}

func requireRouteError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
