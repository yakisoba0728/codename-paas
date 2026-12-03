package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func TestRouteOwnershipLive(t *testing.T) {
	ctx, api := openFixture(t, API)
	const address = "pending-ownership.example.test"
	now := time.Now().UTC()
	key := ports.HostClaim{Host: address, Organization: scopeA.Ref().OrganizationID, Installation: scopeA.Ref().InstallationID}
	token := issueChallenge(t, ctx, api, key, now)
	_, worker := openFixture(t, Worker)
	_, err := worker.RouteOwnership(scopeA).GetOrIssue(ctx, key, token, now)
	if !errors.Is(err, ErrTenantScope) {
		t.Fatalf("worker issued a TXT challenge: %v", err)
	}
	key.Route = workID("00000000-0000-4000-8000-0000000007a1")
	err = api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		binding, err := RouteHostBinding(transaction)
		if err != nil {
			return err
		}
		current, err := binding.Lookup(ctx, address)
		if err != nil || current != (ports.HostClaim{}) {
			t.Fatalf("pending token reserved the host: %v, %v", current, err)
		}
		tampered := token
		tampered.Value = rand.Text()
		return binding.Reserve(ctx, key, tampered)
	})
	if !errors.Is(err, errcode.ROUTE002) {
		t.Fatalf("wrong proof was accepted: %v", err)
	}
	requireOK(t, bindFixtureRoute(ctx, api, key, token))
	requireOK(t, api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		binding, err := RouteHostBinding(transaction)
		if err != nil {
			return err
		}
		current, err := binding.Lookup(ctx, address)
		if err != nil || current != key {
			t.Fatalf("binding differs from the committed reservation: %v, %v", current, err)
		}
		var tokens int
		tx := transaction.(*tenantTx)
		requireOK(t, tx.raw.QueryRow(ctx, "SELECT count(*) FROM route_dns_challenges WHERE host = $1", address).Scan(&tokens))
		if tokens != 0 {
			t.Fatal("bound token was not consumed")
		}
		key.Route = workID("00000000-0000-4000-8000-0000000007a2")
		if err := binding.Reserve(ctx, key, ports.PendingTXT{}); !errors.Is(err, errcode.ROUTE001) {
			t.Fatalf("duplicate reservation: %v", err)
		}
		return nil
	}))
}

func issueChallenge(t *testing.T, ctx context.Context, api *Store, key ports.HostClaim, now time.Time) ports.PendingTXT {
	t.Helper()
	store := api.RouteOwnership(scopeA)
	token, err := store.GetOrIssue(ctx, key, ports.PendingTXT{Value: rand.Text(), ExpiresAt: now.Add(7 * 24 * time.Hour)}, now)
	requireOK(t, err)
	reused, err := store.GetOrIssue(ctx, key, ports.PendingTXT{Value: rand.Text(), ExpiresAt: token.ExpiresAt}, now)
	requireOK(t, err)
	if token != reused || token.ExpiresAt.Sub(now) < 7*24*time.Hour-time.Second {
		t.Fatal("live challenge was rotated or has the wrong lifetime")
	}
	return token
}

func bindFixtureRoute(ctx context.Context, api *Store, key ports.HostClaim, token ports.PendingTXT) error {
	return api.InTenantTx(ctx, scopeA, ports.ReadWrite, func(ctx context.Context, transaction ports.TenantTx) error {
		binding, err := RouteHostBinding(transaction)
		if err != nil {
			return err
		}
		if err := binding.Reserve(ctx, key, token); err != nil {
			return err
		}
		tx := transaction.(*tenantTx)
		group := mustID("00000000-0000-4000-8000-0000000007b1")
		service := mustID("00000000-0000-4000-8000-0000000007b2")
		project := mustID(projectA)
		environment := mustID("00000000-0000-4000-8000-0000000000a3")
		app := mustID("00000000-0000-4000-8000-0000000000a8")
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO placement_groups (org_id, id, name, runtime) VALUES ($1, $2, 'ownership-fixture', 'docker')`,
				[]any{tx.org(), group}},
			{`INSERT INTO placement_group_grants (org_id, project_id, environment_id, group_id) VALUES ($1, $2, $3, $4)`,
				[]any{tx.org(), project, environment, group}},
			{`INSERT INTO services (org_id, project_id, environment_id, application_id, id, name, availability, spec)
				VALUES ($1, $2, $3, $4, $5, 'ownership-fixture', 'replicated', '{}')`,
				[]any{tx.org(), project, environment, app, service}},
			{`INSERT INTO routes (org_id, project_id, environment_id, application_id, service_id, id, host, port_name,
				exposure_mode, dns_mode, routing_mode, selected_group_id) VALUES ($1, $2, $3, $4, $5, $6, $7,
				'http', 'edge', 'manual', 'single', $8)`,
				[]any{tx.org(), project, environment, app, service, postgresID(key.Route), key.Host, group}},
		} {
			if _, err := tx.raw.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	})
}
