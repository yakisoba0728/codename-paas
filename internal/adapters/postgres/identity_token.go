package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var adminPermissions = []string{
	"applications:read", "applications:write", "releases:read", "releases:write", "artifacts:write",
	"operations:read", "operations:cancel", "logs:read", "events:read", "inventory:read", "servers:write",
	"placements:write", "routes:write", "providers:write", "backups:write", "secrets:read-metadata",
	"secrets:write-reference", "secrets:write-value", "organizations:read", "projects:read",
	"projects:write", "environments:read", "environments:write", "routes:read", "providers:read",
	"backups:read", "notifications:read", "notifications:write", "registries:read", "registries:write",
	"sources:read", "sources:write", "audit:read",
}

func (r *identityRows) TokenGrant(ctx context.Context, subject model.SubjectID, scope model.ScopeRef) (identity.TokenGrant, error) {
	if r.tenant.session.scope.Ref() != scope || r.tenant.session.PrincipalID() != subject {
		return identity.TokenGrant{}, errcode.AUTH002
	}
	boundary, err := r.q.LockTokenScope(ctx, tokenScope(scope))
	if err != nil {
		return identity.TokenGrant{}, lookupError(err)
	}
	role, err := r.q.LockOrganizationMembership(ctx, sqlgen.LockOrganizationMembershipParams{
		OrgID: postgresID(scope.OrganizationID), UserID: postgresID(work.ID(subject)),
	})
	if err != nil || role != "admin" {
		return identity.TokenGrant{}, lookupError(err)
	}
	generation := boundary.OPolicyGeneration
	if scope.EnvironmentID != (work.ID{}) {
		environment, err := r.q.ReadPlanEnvironment(ctx, sqlgen.ReadPlanEnvironmentParams{
			OrgID: postgresID(scope.OrganizationID), ProjectID: postgresID(scope.ProjectID), ID: postgresID(scope.EnvironmentID),
		})
		if err != nil {
			return identity.TokenGrant{}, lookupError(err)
		}
		generation = environment.PolicyGeneration
	}
	permissions := make([]string, 0, len(adminPermissions))
	for _, permission := range adminPermissions {
		if policy.DelegablePermission(permission) &&
			(permission != "audit:read" || policy.OrganizationWide(scope, work.ID{})) {
			permissions = append(permissions, permission)
		}
	}
	return identity.TokenGrant{Scope: scope, Permissions: permissions, MaxRisk: model.RiskDestructive,
		Toolsets:         []string{"read", "deploy", "config", "routes", "servers", "backups"},
		PolicyGeneration: work.Generation(unsignedCounter(generation)), CanIssue: true}, nil
}

func tokenScope(scope model.ScopeRef) sqlgen.LockTokenScopeParams {
	return sqlgen.LockTokenScopeParams{
		OrgID: postgresID(scope.OrganizationID), InstallationID: postgresID(scope.InstallationID),
		ProjectID: postgresID(scope.ProjectID), EnvironmentID: postgresID(scope.EnvironmentID),
	}
}

func (r *identityRows) TokenByMAC(ctx context.Context, mac work.Digest) (identity.TokenRecord, error) {
	if err := r.q.BindCredentialMAC(ctx, mac[:]); err != nil {
		return identity.TokenRecord{}, lookupError(err)
	}
	row, err := r.q.ReadAPICredential(ctx, mac[:])
	if err != nil {
		return identity.TokenRecord{}, lookupError(err)
	}
	scope := r.credentialScope(row.OrgID, row.ProjectID, row.EnvironmentID)
	issuerRevoked := false
	if err := r.owner.authorizedTokenIssuer(ctx, r.q, scope, row.IssuedBy); err != nil {
		if !errors.Is(err, errcode.AUTH001) {
			return identity.TokenRecord{}, err
		}
		installation, err := r.q.TokenOrganizationInstallation(ctx, row.OrgID)
		if err != nil || installation.Bytes != r.owner.installation {
			return identity.TokenRecord{}, lookupError(err)
		}
		issuerRevoked = true
	}
	return identity.TokenRecord{ID: row.ID.Bytes, Issuer: model.SubjectID(row.IssuedBy.Bytes), MAC: mac,
		TokenSpec: identity.TokenSpec{Kind: identity.TokenKind(row.Kind), Scope: scope, Application: row.ApplicationID.Bytes,
			Permissions: row.ScopeNames, Risk: model.Risk(row.MaxRisk), Toolsets: row.Toolsets, IPs: row.IpAllowlist},
		CredentialGeneration: work.Generation(unsignedCounter(row.TCredentialGeneration)), TrustGeneration: work.Generation(unsignedCounter(row.TTrustGeneration)),
		ExpiresAt: row.ExpiresAt.Time, RevokedAt: row.RevokedAt.Time, IssuerRevoked: issuerRevoked}, nil
}

func (s *IdentityStore) authorizedTokenIssuer(ctx context.Context, q *sqlgen.Queries, scope model.ScopeRef, issuer pgtype.UUID) error {
	org := postgresID(scope.OrganizationID)
	if err := q.BindIdentityOrganization(ctx, org); err != nil {
		return lookupError(err)
	}
	_, err := q.AuthorizedOrganization(ctx, sqlgen.AuthorizedOrganizationParams{
		InstallationID: postgresID(scope.InstallationID), ID: org, UserID: issuer,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errcode.AUTH001
	}
	return lookupError(err)
}

func (r *identityRows) credentialScope(org, project, env pgtype.UUID) model.ScopeRef {
	return model.ScopeRef{InstallationID: r.owner.installation, OrganizationID: org.Bytes,
		ProjectID: project.Bytes, EnvironmentID: env.Bytes}
}

func (r *identityRows) InsertToken(ctx context.Context, token identity.TokenRecord) error {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return err
	}
	scope := tokenScope(token.Scope)
	tokenID, issuer := postgresID(token.ID), postgresID(work.ID(token.Issuer))
	if token.Kind == identity.TokenEnrollment {
		return r.insertEnrollmentToken(ctx, token)
	}
	if token.Kind == identity.TokenConfirmation {
		if token.MaxChanges < 0 || token.MaxChanges > 100 {
			return errcode.REQ006
		}
		var digest any
		if token.PlanID != (model.PlanID{}) {
			digest = token.PlanDigest[:]
		}
		return databaseError("could not insert confirmation credential", r.q.InsertConfirmationCredential(ctx, sqlgen.InsertConfirmationCredentialParams{
			OrgID: scope.OrgID, ID: tokenID, ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID,
			IssuedBy: issuer, TokenMac: token.MAC[:], RiskLevel: sqlgen.Risk(token.Risk),
			MaxChanges: pgtype.Int4{Int32: int32(token.MaxChanges), Valid: token.MaxChanges > 0},
			PlanID:     postgresID(work.ID(token.PlanID)), PlanDigest: digest, TrustGeneration: signedStepGeneration(uint64(token.TrustGeneration)),
			PolicyGeneration: signedStepGeneration(uint64(token.PolicyGeneration)), CredentialGeneration: signedStepGeneration(uint64(token.CredentialGeneration)),
			ExpiresAt: timestamp(token.ExpiresAt),
		}))
	}
	application := postgresID(token.Application)
	if application.Valid {
		if _, err := r.q.FindTokenApplication(ctx, sqlgen.FindTokenApplicationParams{OrgID: scope.OrgID,
			ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID, ID: application}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errcode.RES001
			}
			return lookupError(err)
		}
	}
	if err := r.q.InsertAPICredential(ctx, sqlgen.InsertAPICredentialParams{
		OrgID: scope.OrgID, ID: tokenID, ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID,
		ApplicationID: application, IssuedBy: issuer, Kind: string(token.Kind), ScopeNames: token.Permissions,
		MaxRisk: sqlgen.NullRisk{Risk: sqlgen.Risk(token.Risk), Valid: token.Risk != ""}, Toolsets: token.Toolsets,
		IpAllowlist: token.IPs, CredentialGeneration: signedStepGeneration(uint64(token.CredentialGeneration)),
		TrustGeneration: signedStepGeneration(uint64(token.TrustGeneration)), ExpiresAt: timestamp(token.ExpiresAt),
	}); err != nil {
		return databaseError("could not insert API credential", err)
	}
	if err := r.q.BindCredentialMAC(ctx, token.MAC[:]); err != nil {
		return lookupError(err)
	}
	return databaseError("could not index API credential", r.q.IndexAPICredential(ctx, sqlgen.IndexAPICredentialParams{
		OrgID: scope.OrgID, TokenID: tokenID, TokenMac: token.MAC[:],
	}))
}

func (r *identityRows) TokenForRevoke(ctx context.Context, id work.ID) (identity.TokenRecord, error) {
	org, token := postgresID(r.tenant.session.scope.Ref().OrganizationID), postgresID(id)
	row, err := r.q.LockAPICredential(ctx, sqlgen.LockAPICredentialParams{OrgID: org, ID: token})
	if errors.Is(err, pgx.ErrNoRows) {
		confirmation, err := r.q.LockConfirmationCredential(ctx, sqlgen.LockConfirmationCredentialParams{OrgID: org, ID: token})
		if errors.Is(err, pgx.ErrNoRows) {
			return r.enrollmentTokenForRevoke(ctx, org, token)
		}
		return identity.TokenRecord{ID: confirmation.ID.Bytes, Issuer: model.SubjectID(confirmation.IssuedBy.Bytes),
			TokenSpec: identity.TokenSpec{Kind: identity.TokenConfirmation, Scope: r.credentialScope(org, confirmation.ProjectID, confirmation.EnvironmentID)},
			ExpiresAt: confirmation.ExpiresAt.Time, RevokedAt: confirmation.RevokedAt.Time}, lookupError(err)
	}
	return identity.TokenRecord{ID: row.ID.Bytes, Issuer: model.SubjectID(row.IssuedBy.Bytes),
		TokenSpec: identity.TokenSpec{Kind: identity.TokenKind(row.Kind), Scope: r.credentialScope(org, row.ProjectID, row.EnvironmentID)},
		ExpiresAt: row.ExpiresAt.Time, RevokedAt: row.RevokedAt.Time}, lookupError(err)
}

func (r *identityRows) RevokeToken(ctx context.Context, id work.ID, now time.Time) error {
	org, token := postgresID(r.tenant.session.scope.Ref().OrganizationID), postgresID(id)
	count, err := r.q.RevokeAPICredential(ctx, sqlgen.RevokeAPICredentialParams{OrgID: org, ID: token, RevokedAt: timestamp(now)})
	if err != nil || count == 1 {
		return requireWrite(count, err)
	}
	count, err = r.q.RevokeConfirmationCredential(ctx, sqlgen.RevokeConfirmationCredentialParams{
		OrgID: org, ID: token, RevokedAt: timestamp(now),
	})
	if err != nil || count == 1 {
		return requireWrite(count, err)
	}
	return r.revokeEnrollmentToken(ctx, org, token, now)
}

func (r *identityRows) ConfirmationByMAC(ctx context.Context, mac work.Digest) (identity.TokenRecord, error) {
	org := postgresID(r.tenant.session.scope.Ref().OrganizationID)
	row, err := r.q.ReadConfirmationCredential(ctx, sqlgen.ReadConfirmationCredentialParams{OrgID: org, TokenMac: mac[:]})
	if err != nil {
		return identity.TokenRecord{}, lookupError(err)
	}
	scope := r.credentialScope(org, row.ProjectID, row.EnvironmentID)
	if err := r.owner.authorizedTokenIssuer(ctx, r.q, scope, row.IssuedBy); err != nil {
		return identity.TokenRecord{}, err
	}
	return identity.TokenRecord{ID: row.ID.Bytes, Issuer: model.SubjectID(row.IssuedBy.Bytes), MAC: mac,
		TokenSpec: identity.TokenSpec{Kind: identity.TokenConfirmation, Scope: scope, Risk: model.Risk(row.RiskLevel),
			MaxChanges: int(row.MaxChanges.Int32), PlanID: model.PlanID(row.PlanID.Bytes), PlanDigest: digestValue(row.PlanDigest)},
		ExpiresAt: row.ExpiresAt.Time, RevokedAt: row.RevokedAt.Time, CredentialGeneration: work.Generation(unsignedCounter(row.CredentialGeneration)),
		TrustGeneration: work.Generation(unsignedCounter(row.TrustGeneration)), PolicyGeneration: work.Generation(unsignedCounter(row.PolicyGeneration))}, nil
}

func (r *identityRows) ConsumeConfirmation(ctx context.Context, id work.ID, plan model.PlanID, now time.Time) (bool, error) {
	if err := requireUpgradeWrites(ctx, r.q, r.owner.installation); err != nil {
		return false, err
	}
	count, err := r.q.ConsumeConfirmationCredential(ctx, sqlgen.ConsumeConfirmationCredentialParams{
		OrgID: postgresID(r.tenant.session.scope.Ref().OrganizationID), TokenID: postgresID(id),
		PlanID: postgresID(work.ID(plan)), ConsumedAt: timestamp(now),
	})
	return count == 1, databaseError("could not consume confirmation credential", err)
}
