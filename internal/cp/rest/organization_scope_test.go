package rest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

type organizationTokenStore struct {
	identity.Store
	identity.Rows
	token identity.TokenRecord
}

func (s organizationTokenStore) InIdentityTx(ctx context.Context, _ work.ID, read func(context.Context, identity.Rows) error) error {
	return read(ctx, s)
}

func (s organizationTokenStore) TokenByMAC(context.Context, work.Digest) (identity.TokenRecord, error) {
	return s.token, nil
}

func (s organizationTokenStore) TrustGeneration(context.Context) (work.Generation, error) {
	return s.token.TrustGeneration, nil
}

func (s organizationTokenStore) User(context.Context, model.SubjectID) (identity.User, error) {
	return identity.User{ID: s.token.Issuer, CredentialGeneration: s.token.CredentialGeneration}, nil
}

func TestOrganizationRouteChecksTokenScope(t *testing.T) {
	spec, err := server.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := catalog(spec)
	if err != nil {
		t.Fatal(err)
	}
	org, foreign, install := work.ID{1}, work.ID{2}, work.ID{3}
	store := organizationTokenStore{token: identity.TokenRecord{
		TokenSpec: identity.TokenSpec{Kind: identity.TokenPAT, Scope: model.ScopeRef{InstallationID: install, OrganizationID: org}},
		ID:        work.ID{4}, Issuer: model.SubjectID(work.ID{5}), ExpiresAt: time.Now().Add(time.Hour),
		TrustGeneration: 1, CredentialGeneration: 1,
	}}
	material := [32]byte{1}
	key := secretvalue.New(material[:])
	t.Cleanup(key.Destroy)
	service, err := identity.New(store, clock.Real{}, id.Random{}, install, key)
	if err != nil {
		t.Fatal(err)
	}
	handlers := IdentityHandlers{service: service}
	token := secretvalue.New([]byte("cdn_pat_" + strings.Repeat("A", 43)))
	t.Cleanup(token.Destroy)
	for route, op := range operations {
		if op.surface != management || !strings.Contains(route.path, "{orgId}") {
			continue
		}
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			auth := Authorization{Operation: op.id, Policy: op.policy, OrganizationID: org.String(), Bearer: token}
			if _, _, err := handlers.authenticateCredential(t.Context(), auth); err != nil {
				t.Fatalf("credential scoped to the route organization was rejected: %v", err)
			}
			auth.OrganizationID = foreign.String()
			if _, _, err := handlers.authenticateCredential(t.Context(), auth); !errors.Is(err, errcode.RES001) {
				t.Fatalf("foreign organization: got %v, want %v", err, errcode.RES001)
			}
		})
	}
}
