package rest

import (
	"context"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) getProviderAccount(ctx context.Context, req server.GetProviderAccountRequestObject) (server.GetProviderAccountResponseObject, error) {
	body, err := getOrganizationEdge(s, ctx, req.OrgId, req.ProviderAccountId, s.deps.Edge.Inventory.ProviderAccounts, providerAccountView)
	return server.GetProviderAccount200JSONResponse{Body: body, Headers: server.GetProviderAccount200ResponseHeaders{
		ETag: edgeETag(body.Metadata.ResourceVersion),
	}}, err
}

func (s *strictServer) listProviderAccount(ctx context.Context, req server.ListProviderAccountRequestObject) (server.ListProviderAccountResponseObject, error) {
	scope, err := s.edgeScope(ctx, req.OrgId, server.UID{}, server.UID{})
	if err != nil {
		return nil, err
	}
	items, next, err := edgePage(ctx, s.deps.Edge, "listProviderAccount", ports.EdgeQuery{Scope: scope},
		req.Params.PageSize, req.Params.PageToken, s.deps.Edge.Inventory.ProviderAccounts, func(row ports.EdgeProviderAccount) (server.ProviderAccount, error) {
			return providerAccountView(req.OrgId, row)
		})
	return server.ListProviderAccount200JSONResponse{Items: items, NextPageToken: next}, err
}

func providerAccountView(org server.UID, row ports.EdgeProviderAccount) (server.ProviderAccount, error) {
	body := server.ProviderAccount{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "ProviderAccount", Metadata: orgEdgeMetadata(org, row.EdgeMetadata),
		Spec: server.ProviderAccountSpec{
			AccountId: row.Account, Type: server.ProviderAccountSpecType(row.Type), CredentialRef: server.UID(row.Credential),
		},
		Status: &server.ProviderAccountStatus{
			Phase: server.ProviderAccountStatusPhasePending, Conditions: []server.Condition{}, LastVerifiedAt: row.Verified,
		},
	}
	if len(row.Zones) > 0 {
		body.Spec.ZoneRefs = &row.Zones
	}
	if len(row.Tags) > 0 {
		tags := make([]server.ProviderAccountSpecAllowedTags, 0, len(row.Tags))
		for _, tag := range row.Tags {
			tags = append(tags, server.ProviderAccountSpecAllowedTags(tag))
		}
		body.Spec.AllowedTags = &tags
	}
	if checked := scopeCheckedAt(row); checked != nil {
		body.Status.Phase = server.ProviderAccountStatusPhaseDegraded
		if row.Active {
			body.Status.Phase = server.ProviderAccountStatusPhaseReady
			body.Status.ObservedGeneration = int(row.Generation)
		}
		body.Status.Scope = &server.ProviderScope{Allowed: row.Active, ScopeKnown: row.CheckOutcome != ports.ProviderAccountUnknown, VerifiedAt: *checked}
	}
	version, err := edgeVersion(body)
	body.Metadata.ResourceVersion = version
	return body, err
}

func (s *strictServer) storedProviderVerification(ctx context.Context, req server.VerifyProviderAccountRequestObject) (server.Verification, error) {
	return getOrganizationEdge(s, ctx, req.OrgId, req.ProviderAccountId, s.deps.Edge.Inventory.ProviderAccounts,
		func(_ server.UID, row ports.EdgeProviderAccount) (server.Verification, error) {
			now := s.deps.Edge.Clock.Now().UTC()
			condition := server.Condition{Type: "ProviderScopeVerified", Status: "Unknown", Reason: "ScopePending", LastTransitionTime: now}
			if checked := scopeCheckedAt(row); checked != nil {
				condition.LastTransitionTime = *checked
				switch {
				case row.Active:
					condition.Status, condition.Reason = "True", "ScopeVerified"
				case row.CheckOutcome == ports.ProviderAccountUnknown:
					condition.Reason = "ResultUnknown"
				default:
					condition.Status, condition.Reason = "False", "ScopeUnverified"
				}
			}
			return server.Verification{CheckedAt: condition.LastTransitionTime, Conditions: []server.Condition{condition}}, nil
		})
}

func scopeCheckedAt(row ports.EdgeProviderAccount) *time.Time {
	if row.Checked != nil {
		return row.Checked
	}
	return row.Verified
}
