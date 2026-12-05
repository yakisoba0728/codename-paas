package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/domain/policy"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

var humanPermissions = append([]string{"human", "human-mfa", "human-fresh-mfa"}, adminPermissions...)

var _ policy.Source = (*PlanStore)(nil)

func (s *PlanStore) Access(ctx context.Context, principal ports.Principal, resource ports.ScopedResource) (access policy.Access, err error) {
	scope, err := model.NewTenantScope(principal, scopeKind(resource.Scope), resource.Scope)
	if err != nil {
		return access, errcode.AUTH002
	}
	err = s.identity.store.InTenantTx(ctx, scope, ports.ReadWrite, func(ctx context.Context, tx ports.TenantTx) error {
		rows, err := s.InTenant(tx)
		if err != nil {
			return err
		}
		access, _, err = rows.(*planRows).access(ctx, principal, resource)
		return err
	})
	return access, err
}

func scopeKind(ref model.ScopeRef) work.ScopeKind {
	switch {
	case ref.EnvironmentID != (work.ID{}):
		return work.ScopeEnvironment
	case ref.ProjectID != (work.ID{}):
		return work.ScopeProject
	default:
		return work.ScopeOrganization
	}
}

func (r *planRows) Boundary(ctx context.Context, principal ports.Principal, action model.Action, resource ports.ScopedResource, input json.RawMessage) (plans.Boundary, error) {
	rule, ok := policy.Lookup(action)
	if !ok {
		return plans.Boundary{}, errcode.AUTH002
	}
	access, trust, err := r.access(ctx, principal, resource)
	if err != nil {
		if plans.EdgeConfiguration(action) && errors.Is(err, ErrNotFound) {
			return plans.Boundary{}, errcode.RES001
		}
		return plans.Boundary{}, err
	}
	boundary := plans.Boundary{Access: access, Resource: resource, TrustGeneration: trust,
		Policy: ports.PolicySnapshot{Risk: rule.Risk, Generation: access.Generation}}
	if input == nil {
		return boundary, nil
	}
	if r.store.evaluate == nil {
		return plans.Boundary{}, errcode.AUTH002
	}
	if action == model.PlanAgentRevoke || model.CheckpointRevocationPlan(action) || action == model.PlanTransitionAdoption || IsBackupConfiguration(action) || IsBackupJob(action) || plans.EdgeConfiguration(action) {
		if _, err := policy.Evaluate(access, principal, action, resource, boundary.Policy, false); err != nil {
			return plans.Boundary{}, err
		}
	}
	value, err := r.store.evaluate(ctx, r.tenantTx, action, resource, input)
	if err != nil {
		return plans.Boundary{}, err
	}
	boundary.SubjectName = value.SubjectName
	boundary.RequireFreshMFA = value.RequireFreshMFA
	if action == "planOperationCancel" && value.Application != (work.ID{}) && value.Application == access.Target {
		boundary.Access.Target = resource.Resource.ID
	}
	r.supplyDiff = value.SupplyDiff
	boundary.Resource, boundary.Policy.Risk = value.Resource, value.Risk
	boundary.Irreversible, boundary.Changes, boundary.DiffDigest = value.Irreversible, value.Changes, value.DiffDigest
	return boundary, nil
}

func (r *planRows) access(ctx context.Context, principal ports.Principal, resource ports.ScopedResource) (policy.Access, work.Generation, error) {
	ref := resource.Scope
	if !principal.Valid() || r.session.scope.Ref() != ref {
		return policy.Access{}, 0, errcode.AUTH002
	}
	rows := &identityRows{owner: r.store.identity, q: r.queries, tenant: r.tenantTx}
	boundary, err := r.queries.LockTokenScope(ctx, tokenScope(ref))
	if err != nil {
		return policy.Access{}, 0, unknownOperation(err)
	}
	trust, err := rows.TrustGeneration(ctx)
	if err != nil {
		return policy.Access{}, 0, err
	}
	access := policy.Access{Subject: principal, Scope: ref, Generation: work.Generation(unsignedCounter(boundary.OPolicyGeneration)),
		AIWriteDisabled: boundary.AiWriteDisabled, ConfirmationRisks: []model.Risk{}}
	if ref.EnvironmentID != (work.ID{}) {
		env, err := r.queries.ReadPlanEnvironment(ctx, sqlgen.ReadPlanEnvironmentParams{
			OrgID: r.org(), ProjectID: postgresID(ref.ProjectID), ID: postgresID(ref.EnvironmentID),
		})
		if err != nil {
			return policy.Access{}, 0, unknownOperation(err)
		}
		access.Generation = max(access.Generation, work.Generation(unsignedCounter(env.PolicyGeneration)))
		access.AllowUnprotectedChange = !env.Protected
		for _, risk := range env.ConfirmationRisks {
			access.ConfirmationRisks = append(access.ConfirmationRisks, model.Risk(risk))
		}
	}
	switch principal.Kind() {
	case model.SubjectHuman:
		if r.session.scope.Subject() != principal {
			return policy.Access{}, 0, errcode.AUTH002
		}
		err = r.humanAccess(ctx, rows, &access)
	case model.SubjectAutomation:
		err = r.tokenAccess(ctx, rows, &access, trust)
	case model.SubjectSystem:
		err = errcode.AUTH002
	}
	return access, trust, err
}

func (r *planRows) humanAccess(ctx context.Context, rows *identityRows, access *policy.Access) error {
	session := boundHumanSession(ctx)
	if session.Subject != access.Subject.ID() {
		return errcode.AUTH001
	}
	stored, err := rows.Session(ctx, session.ID)
	if err != nil {
		return err
	}
	user, err := rows.User(ctx, session.Subject)
	if err != nil {
		return err
	}
	now := time.Now()
	if stored.ID != session.ID || stored.Subject != session.Subject || stored.Revoked || !stored.ExpiresAt.After(now) ||
		!stored.LastSeenAt.Add(30*time.Minute).After(now) || user.Disabled || user.ID != session.Subject ||
		user.CredentialGeneration != stored.CredentialGeneration {
		return errcode.AUTH001
	}
	trust, err := rows.TrustGeneration(ctx)
	if err != nil || trust != stored.TrustGeneration {
		if err != nil {
			return err
		}
		return errcode.AUTH001
	}
	if err := r.lockMember(ctx, postgresID(work.ID(session.Subject))); err != nil {
		return err
	}
	access.Credential, access.MFA, access.Permissions = policy.Human, !stored.RecentMFAAt.IsZero(), humanPermissions
	return nil
}

func (r *planRows) lockMember(ctx context.Context, subject pgtype.UUID) error {
	role, err := r.queries.LockOrganizationMembership(ctx, sqlgen.LockOrganizationMembershipParams{OrgID: r.org(), UserID: subject})
	if err := lookupError(err); err != nil {
		return err
	}
	if role != "admin" {
		return errcode.AUTH002
	}
	return nil
}

func (r *planRows) tokenAccess(ctx context.Context, rows *identityRows, access *policy.Access, trust work.Generation) error {
	token, err := r.queries.LockPlanToken(ctx, sqlgen.LockPlanTokenParams{
		OrgID: r.org(), ID: postgresID(work.ID(access.Subject.ID())),
	})
	if err != nil {
		if err := lookupError(err); err != nil {
			return err
		}
		return errcode.AUTH001
	}
	issuer, err := rows.User(ctx, model.SubjectID(token.IssuedBy.Bytes))
	if err != nil {
		return err
	}
	if token.RevokedAt.Valid || !token.ExpiresAt.Time.After(time.Now()) ||
		work.Generation(unsignedCounter(token.TTrustGeneration)) != trust || work.Generation(unsignedCounter(token.TCredentialGeneration)) != issuer.CredentialGeneration ||
		issuer.Disabled || issuer.ID != model.SubjectID(token.IssuedBy.Bytes) {
		return errcode.AUTH001
	}
	if err := r.lockMember(ctx, token.IssuedBy); err != nil {
		return err
	}
	access.Scope = r.scopeFor(token.ProjectID, token.EnvironmentID)
	access.Credential, access.Permissions = credentialKind(token.Kind), token.ScopeNames
	access.Tools, access.Target, access.MaxRisk = token.Toolsets, token.ApplicationID.Bytes, model.Risk(token.MaxRisk)
	return nil
}

func (s *IdentityStore) ResolveEnvironment(ctx context.Context, organization, environment work.ID, subject ports.Principal) (work.ID, error) {
	scope, err := model.NewTenantScope(subject, work.ScopeOrganization, model.ScopeRef{InstallationID: s.installation, OrganizationID: organization})
	if err != nil {
		return work.ID{}, errcode.RES001
	}
	var project work.ID
	err = s.store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		rows := transaction.(*tenantTx)
		value, err := rows.queries.ResolveEnvironmentProject(ctx, sqlgen.ResolveEnvironmentProjectParams{OrgID: rows.org(), ID: postgresID(environment)})
		project = value.Bytes
		return lookupError(err)
	})
	if err == nil && project == (work.ID{}) {
		return project, errcode.RES001
	}
	return project, err
}

func (s *IdentityStore) ResolvePlanDigest(ctx context.Context, scope model.TenantScope, digest work.Digest) (model.PlanID, error) {
	var plan model.PlanID
	err := s.store.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, transaction ports.TenantTx) error {
		rows := transaction.(*tenantTx)
		ref := scope.Ref()
		value, err := rows.queries.ResolvePlanByDigest(ctx, sqlgen.ResolvePlanByDigestParams{OrgID: rows.org(),
			ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), PlanDigest: digest[:]})
		plan = model.PlanID(value.Bytes)
		return lookupError(err)
	})
	if err == nil && plan == (model.PlanID{}) {
		return plan, errcode.RES001
	}
	return plan, err
}

func (s *IdentityStore) ResolveApproval(ctx context.Context, scope model.TenantScope, approval work.ID) (plans.ApprovalItem, error) {
	var item plans.ApprovalItem
	err := s.InTenantTx(ctx, scope, ports.ReadOnly, func(ctx context.Context, tx ports.TenantTx) error {
		rows := tx.(*tenantTx)
		ref := scope.Ref()
		value, err := rows.queries.ResolveApprovalForStepUp(ctx, sqlgen.ResolveApprovalForStepUpParams{
			OrgID: rows.org(), ID: postgresID(approval), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
		})
		if err == nil {
			item = plans.ApprovalItem{ID: approval, PlanID: model.PlanID(value.PlanID.Bytes), Digest: digestValue(value.APlanDigest)}
		}
		return lookupError(err)
	})
	if err == nil && item.ID == (work.ID{}) {
		return item, errcode.RES001
	}
	return item, err
}

func (s *IdentityStore) InTenantTx(ctx context.Context, scope ports.TenantScope, mode ports.TxMode, fn func(context.Context, ports.TenantTx) error) error {
	if scope.Ref().InstallationID != s.installation {
		return ErrTenantScope
	}
	return s.store.InTenantTx(ctx, scope, mode, fn)
}
