package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type TokenKind string

const (
	TokenPAT          TokenKind = "pat"
	TokenCI           TokenKind = "ci"
	TokenAI           TokenKind = "ai"
	TokenConfirmation TokenKind = "confirmation"
	TokenEnrollment   TokenKind = "enrollment"
)

type TokenSpec struct {
	Kind        TokenKind
	Scope       model.ScopeRef
	Application work.ID
	Permissions []string
	Toolsets    []string
	Risk        model.Risk
	IPs         []netip.Prefix
	TTL         time.Duration
	PlanID      model.PlanID
	PlanDigest  work.Digest
	MaxChanges  int
	Enrollment  EnrollmentScope `json:"-"`
}

type TokenGrant struct {
	Scope            model.ScopeRef
	Permissions      []string
	Toolsets         []string
	MaxRisk          model.Risk
	PolicyGeneration work.Generation
	CanIssue         bool
}

type TokenRecord struct {
	TokenSpec
	ID                   work.ID
	Issuer               model.SubjectID
	MAC                  work.Digest
	IssuedAt             time.Time
	ExpiresAt            time.Time
	CredentialGeneration work.Generation
	TrustGeneration      work.Generation
	PolicyGeneration     work.Generation
	RevokedAt            time.Time
	IssuerRevoked        bool
}

type IssuedToken struct {
	ID        work.ID
	ExpiresAt time.Time
	Value     secretvalue.Value
}

func (k TokenKind) prefix() string {
	switch k {
	case TokenPAT:
		return "cdn_pat_"
	case TokenCI:
		return "cdn_ci_"
	case TokenAI:
		return "cdn_ai_"
	case TokenConfirmation:
		return "cdn_cf_"
	case TokenEnrollment:
		return ""
	default:
		return ""
	}
}

func validTokenScope(spec TokenSpec) bool {
	return policy.ValidScope(spec.Scope) && spec.Scope.OrganizationID != (work.ID{}) &&
		(spec.Application == (work.ID{}) || spec.Scope.EnvironmentID != (work.ID{}))
}

func normalizeToken(spec TokenSpec) (TokenSpec, error) {
	if !validTokenScope(spec) || spec.Kind.prefix() == "" {
		return TokenSpec{}, errcode.REQ006
	}
	if spec.Kind == TokenConfirmation {
		return normalizeConfirmation(spec)
	}
	if spec.PlanID != (model.PlanID{}) || spec.PlanDigest != (work.Digest{}) ||
		spec.MaxChanges != 0 || len(spec.Permissions) == 0 || len(spec.Permissions) > 32 {
		return TokenSpec{}, errcode.REQ006
	}
	spec.Permissions = sortedUnique(spec.Permissions)
	for _, scope := range spec.Permissions {
		if !policy.DelegablePermission(scope) ||
			(scope == "audit:read" && !policy.OrganizationWide(spec.Scope, spec.Application)) {
			return TokenSpec{}, errcode.REQ006
		}
	}
	return normalizeDelegation(spec)
}

func normalizeDelegation(spec TokenSpec) (TokenSpec, error) {
	maxTTL, defaultTTL := 90*24*time.Hour, 30*24*time.Hour
	switch spec.Kind {
	case TokenPAT:
		if spec.Application != (work.ID{}) {
			return TokenSpec{}, errcode.REQ006
		}
	case TokenCI:
		maxTTL, defaultTTL = defaultTTL, 7*24*time.Hour
		if spec.Application == (work.ID{}) || !subset(spec.Permissions, []string{"artifacts:write", "releases:write", "operations:read"}) {
			return TokenSpec{}, errcode.REQ006
		}
	case TokenConfirmation, TokenEnrollment:
		return TokenSpec{}, errcode.REQ006
	case TokenAI:
		var err error
		spec, err = normalizeAI(spec)
		if err != nil {
			return TokenSpec{}, err
		}
	}
	if spec.Kind != TokenAI && (spec.Risk != "" || len(spec.Toolsets) != 0 || len(spec.IPs) != 0) {
		return TokenSpec{}, errcode.REQ006
	}
	return withTTL(spec, defaultTTL, maxTTL)
}

func normalizeAI(spec TokenSpec) (TokenSpec, error) {
	if spec.Risk == "" {
		spec.Risk = model.RiskRead
	}
	if len(spec.Toolsets) == 0 {
		spec.Toolsets = []string{"read", "deploy"}
	}
	if spec.Application != (work.ID{}) || len(spec.Toolsets) > 6 || len(spec.IPs) > 32 || policy.RiskRank(spec.Risk) == 0 ||
		!subset(spec.Toolsets, []string{"read", "deploy", "config", "routes", "servers", "backups"}) {
		return TokenSpec{}, errcode.REQ006
	}
	spec.Toolsets = sortedUnique(spec.Toolsets)
	spec.IPs = slices.Clone(spec.IPs)
	for index, prefix := range spec.IPs {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return TokenSpec{}, errcode.REQ006
		}
		spec.IPs[index] = prefix.Masked()
	}
	slices.SortFunc(spec.IPs, netip.Prefix.Compare)
	spec.IPs = slices.Compact(spec.IPs)
	return spec, nil
}

func normalizeConfirmation(spec TokenSpec) (TokenSpec, error) {
	if spec.Scope.EnvironmentID == (work.ID{}) || spec.Application != (work.ID{}) ||
		len(spec.Permissions)+len(spec.Toolsets)+len(spec.IPs) != 0 {
		return TokenSpec{}, errcode.REQ006
	}
	switch spec.Risk {
	case model.RiskRead, model.RiskSafe, model.RiskChange:
		return TokenSpec{}, errcode.REQ006
	case model.RiskSensitive:
		if spec.MaxChanges < 1 || spec.MaxChanges > 100 || spec.PlanID != (model.PlanID{}) || spec.PlanDigest != (work.Digest{}) {
			return TokenSpec{}, errcode.REQ006
		}
	case model.RiskDestructive:
		if spec.MaxChanges != 0 || spec.PlanID == (model.PlanID{}) || spec.PlanDigest == (work.Digest{}) {
			return TokenSpec{}, errcode.REQ006
		}
	default:
		return TokenSpec{}, errcode.REQ006
	}
	return withTTL(spec, 15*time.Minute, 15*time.Minute)
}

func withTTL(spec TokenSpec, defaultTTL, maxTTL time.Duration) (TokenSpec, error) {
	if spec.TTL == 0 {
		spec.TTL = defaultTTL
	}
	if spec.TTL < time.Minute || spec.TTL > maxTTL || spec.TTL%time.Second != 0 {
		return TokenSpec{}, errcode.REQ006
	}
	return spec, nil
}

func sortedUnique(values []string) []string {
	values = slices.Clone(values)
	slices.Sort(values)
	return slices.Compact(values)
}

func subset(values, allowed []string) bool {
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return false
		}
	}
	return true
}

func TokenIntent(spec TokenSpec) (ports.ActionIntent, error) {
	normalized, err := normalizeToken(spec)
	if err != nil {
		return ports.ActionIntent{}, err
	}
	target := normalized.Application
	if normalized.PlanID != (model.PlanID{}) {
		target = work.ID(normalized.PlanID)
	}
	return tokenIntent("createToken", normalized.Scope, target, normalized)
}

func RevokeTokenIntent(scope model.ScopeRef, id work.ID) (ports.ActionIntent, error) {
	if !policy.ValidScope(scope) || scope.OrganizationID == (work.ID{}) || id == (work.ID{}) {
		return ports.ActionIntent{}, errcode.REQ006
	}
	return ports.ActionIntent{Action: "revokeToken", Resource: ports.ScopedResource{
		Scope: scope, Resource: work.ResourceRef{ID: id},
	}, Digest: sha256.Sum256([]byte("{}"))}, nil
}

// RevokeTokenReplayDigest binds revocation replay to the selected token.
func RevokeTokenReplayDigest(scope model.ScopeRef, id work.ID) (work.Digest, error) {
	intent, err := tokenIntent("revokeToken", scope, id, id)
	return intent.Digest, err
}

func tokenIntent(action model.Action, scope model.ScopeRef, target work.ID, input any) (ports.ActionIntent, error) {
	encoded, err := json.Marshal(input)
	if err != nil {
		return ports.ActionIntent{}, errcode.New(errcode.PLATFORM001, err)
	}
	return ports.ActionIntent{
		Action: action, Resource: ports.ScopedResource{Scope: scope, Resource: work.ResourceRef{ID: target}},
		Digest: sha256.Sum256(append([]byte(action+"\x00"), encoded...)),
	}, nil
}

// IssueTokenInTx returns a value to reveal after commit. The caller destroys it if commit fails.
func (s *Service) IssueTokenInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, spec TokenSpec, proof ports.StepUpToken) (IssuedToken, error) {
	spec, err := normalizeToken(spec)
	if err != nil {
		return IssuedToken{}, err
	}
	intent, err := TokenIntent(spec)
	if err != nil {
		return IssuedToken{}, err
	}
	return s.issueTokenWithIntent(ctx, tx, session, spec, intent, proof)
}

func (s *Service) IssueTokenRequestInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, spec TokenSpec, digest work.Digest, proof ports.StepUpToken) (IssuedToken, error) {
	spec, err := normalizeToken(spec)
	if err != nil {
		return IssuedToken{}, err
	}
	intent := ports.ActionIntent{Action: "createToken", Resource: ports.ScopedResource{Scope: spec.Scope}, Digest: digest}
	return s.issueTokenWithIntent(ctx, tx, session, spec, intent, proof)
}

func (s *Service) issueTokenWithIntent(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, spec TokenSpec, intent ports.ActionIntent, proof ports.StepUpToken) (IssuedToken, error) {
	rows, grant, user, trust, err := s.tokenIssuer(ctx, tx, session, spec.Scope)
	if err != nil {
		return IssuedToken{}, err
	}
	if err := validateDelegation(ctx, tx, spec, grant, s.clock.Now()); err != nil {
		return IssuedToken{}, err
	}
	if _, err := s.ConsumeInTx(ctx, tx, session, intent, proof); err != nil {
		return IssuedToken{}, err
	}
	return s.persistToken(ctx, tx, rows, user, grant, trust, spec, func() (secretvalue.Value, work.Digest, error) {
		value, mac := s.credential(spec.Kind.prefix())
		return value, mac, nil
	})
}

func (s *Service) persistToken(ctx context.Context, tx ports.TenantTx, rows TenantRows, user User, grant TokenGrant,
	trust work.Generation, spec TokenSpec, mint EnrollmentMinter) (IssuedToken, error) {
	id, err := s.newID()
	if err != nil {
		return IssuedToken{}, err
	}
	value, mac, err := mint()
	if err != nil {
		return IssuedToken{}, errcode.New(errcode.PLATFORM001, err)
	}
	now := s.clock.Now()
	record := TokenRecord{
		TokenSpec: spec, ID: id, Issuer: user.ID, MAC: mac, IssuedAt: now, ExpiresAt: now.Add(spec.TTL),
		CredentialGeneration: user.CredentialGeneration, TrustGeneration: trust, PolicyGeneration: grant.PolicyGeneration,
	}
	if err := rows.InsertToken(ctx, record); err != nil {
		value.Destroy()
		return IssuedToken{}, err
	}
	if err := tokenAudit(ctx, tx, rows, "createToken"); err != nil {
		value.Destroy()
		return IssuedToken{}, err
	}
	return IssuedToken{ID: id, ExpiresAt: record.ExpiresAt, Value: value}, nil
}

func validateDelegation(ctx context.Context, tx ports.TenantTx, spec TokenSpec, grant TokenGrant, now time.Time) error {
	if !subset(spec.Permissions, grant.Permissions) || !subset(spec.Toolsets, grant.Toolsets) ||
		policy.RiskRank(spec.Risk) > policy.RiskRank(grant.MaxRisk) {
		return errcode.AUTH002
	}
	if spec.Kind != TokenConfirmation || spec.Risk != model.RiskDestructive {
		return nil
	}
	plan, err := tx.Plans().GetForApply(ctx, spec.PlanID)
	if err != nil {
		return err
	}
	if plan.ID != spec.PlanID || plan.Irreversible || plan.Scope != spec.Scope || plan.Risk != spec.Risk ||
		plan.Digest != spec.PlanDigest || !plan.ExpiresAt.After(now) {
		return errcode.APPROVAL002
	}
	return nil
}

func (s *Service) tokenIssuer(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, scope model.ScopeRef) (TenantRows, TokenGrant, User, work.Generation, error) {
	if tx.Session().Scope().Ref() != scope || scope.InstallationID != s.installation ||
		tx.Session().Scope().Subject().Kind() != model.SubjectHuman || tx.Session().PrincipalID() != session.Subject {
		return nil, TokenGrant{}, User{}, 0, errcode.AUTH002
	}
	rows, err := s.store.InTenant(tx)
	if err != nil {
		return nil, TokenGrant{}, User{}, 0, err
	}
	user, err := liveSession(ctx, rows, session, s.clock.Now())
	if err != nil {
		return nil, TokenGrant{}, User{}, 0, err
	}
	grant, err := rows.TokenGrant(ctx, user.ID, scope)
	if err != nil {
		return nil, TokenGrant{}, User{}, 0, err
	}
	if !grant.CanIssue || grant.PolicyGeneration == 0 || !policy.Contains(grant.Scope, scope) {
		return nil, TokenGrant{}, User{}, 0, errcode.AUTH002
	}
	trust, err := rows.TrustGeneration(ctx)
	return rows, grant, user, trust, err
}

type RevokedToken struct {
	ID        work.ID
	Kind      TokenKind
	Scope     model.ScopeRef
	ExpiresAt time.Time
	RevokedAt time.Time
}

func (s *Service) RevokeTokenInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, id work.ID, proof ports.StepUpToken) error {
	_, err := s.RevokeTokenWithMetadataInTx(ctx, tx, session, id, proof, nil)
	return err
}

func (s *Service) RevokeTokenWithMetadataInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, id work.ID, proof ports.StepUpToken,
	findReplay func(context.Context) (work.ID, error)) (RevokedToken, error) {
	scope := tx.Session().Scope().Ref()
	intent, err := RevokeTokenIntent(scope, id)
	if err != nil {
		return RevokedToken{}, err
	}
	rows, _, _, _, err := s.tokenIssuer(ctx, tx, session, scope)
	if err != nil {
		return RevokedToken{}, err
	}
	var replayID work.ID
	if findReplay != nil {
		replayID, err = findReplay(ctx)
		if err != nil {
			return RevokedToken{}, err
		}
		if replayID != (work.ID{}) && replayID != id {
			return RevokedToken{}, errcode.PLATFORM001
		}
	}
	token, err := rows.TokenForRevoke(ctx, id)
	if err != nil {
		return RevokedToken{}, err
	}
	if token.ID != id || !policy.Contains(scope, token.Scope) {
		return RevokedToken{}, errcode.RES001
	}
	result := RevokedToken{ID: token.ID, Kind: token.Kind, Scope: token.Scope, ExpiresAt: token.ExpiresAt, RevokedAt: token.RevokedAt}
	if replayID != (work.ID{}) {
		if result.RevokedAt.IsZero() {
			return RevokedToken{}, errcode.PLATFORM001
		}
		return result, nil
	}
	if !result.RevokedAt.IsZero() {
		return RevokedToken{}, errcode.RES001
	}
	if _, err := s.ConsumeInTx(ctx, tx, session, intent, proof); err != nil {
		return RevokedToken{}, err
	}
	result.RevokedAt = s.clock.Now().Truncate(time.Microsecond)
	if err := rows.RevokeToken(ctx, id, result.RevokedAt); err != nil {
		return RevokedToken{}, err
	}
	if err := tokenAudit(ctx, tx, rows, "revokeToken"); err != nil {
		return RevokedToken{}, err
	}
	return result, nil
}

type AuthenticatedToken struct {
	Principal   ports.Principal
	Kind        TokenKind
	Scope       model.ScopeRef
	Application work.ID
	Permissions []string
	Toolsets    []string
	Risk        model.Risk
}

func (s *Service) AuthenticateToken(ctx context.Context, kind TokenKind, value secretvalue.Value, peer netip.Addr) (AuthenticatedToken, error) {
	if kind != TokenPAT && kind != TokenCI && kind != TokenAI {
		return AuthenticatedToken{}, rejectedCredential("malformed")
	}
	mac, err := s.credentialMAC(kind.prefix(), value)
	if err != nil {
		return AuthenticatedToken{}, rejectedCredential("malformed")
	}
	var token TokenRecord
	err = s.store.InIdentityTx(ctx, s.installation, func(ctx context.Context, rows Rows) error {
		var lookupErr error
		token, lookupErr = rows.TokenByMAC(ctx, mac)
		if lookupErr != nil {
			return lookupErr
		}
		if token.ID == (work.ID{}) {
			return rejectedCredential("unknown")
		}
		if token.Kind != kind || !validTokenScope(token.TokenSpec) || token.Scope.InstallationID != s.installation {
			return rejectedCredential("invalid")
		}
		if err := checkToken(ctx, rows, token, s.clock.Now()); err != nil {
			return err
		}
		if !allowedIP(token.IPs, peer) {
			return rejectedCredential("invalid")
		}
		return nil
	})
	if err != nil {
		return AuthenticatedToken{}, err
	}
	subject, err := model.NewSubject(model.SubjectID(token.ID), model.SubjectAutomation)
	if err != nil {
		return AuthenticatedToken{}, errcode.AUTH001
	}
	permissions := slices.Clone(token.Permissions)
	if !policy.OrganizationWide(token.Scope, token.Application) {
		permissions = slices.DeleteFunc(permissions, func(permission string) bool { return permission == "audit:read" })
	}
	return AuthenticatedToken{
		Principal: subject, Kind: kind, Scope: token.Scope, Application: token.Application,
		Permissions: permissions, Toolsets: slices.Clone(token.Toolsets), Risk: token.Risk,
	}, nil
}

func allowedIP(allowlist []netip.Prefix, peer netip.Addr) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, prefix := range allowlist {
		if prefix.Contains(peer.Unmap()) {
			return true
		}
	}
	return false
}

func checkToken(ctx context.Context, rows userReader, token TokenRecord, now time.Time) error {
	switch {
	case token.ID == (work.ID{}):
		return rejectedCredential("unknown")
	case !token.RevokedAt.IsZero() || token.IssuerRevoked:
		return revokedCredential(token.ID, token.Scope.OrganizationID, model.SubjectID(token.ID))
	case !token.ExpiresAt.After(now):
		return rejectedCredential("expired")
	}
	if err := checkTrust(ctx, rows, token.TrustGeneration); err != nil {
		if errcode.Of(err) == errcode.AUTH001 {
			return revokedCredential(token.ID, token.Scope.OrganizationID, model.SubjectID(token.ID))
		}
		return err
	}
	issuer, err := rows.User(ctx, token.Issuer)
	if err != nil {
		return err
	}
	if issuer.Disabled {
		return inactiveCredential(token.ID, token.Scope.OrganizationID, model.SubjectID(token.ID))
	}
	if issuer.ID != token.Issuer || !active(issuer, token.CredentialGeneration) {
		return revokedCredential(token.ID, token.Scope.OrganizationID, model.SubjectID(token.ID))
	}
	return nil
}

func (s *Service) ConsumeConfirmationInTx(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan, generation work.Generation, changes int, value secretvalue.Value) error {
	if plan.Irreversible || tx.Session().Scope().Ref() != plan.Scope || plan.Scope.InstallationID != s.installation {
		return errcode.APPROVAL002
	}
	mac, err := s.credentialMAC(TokenConfirmation.prefix(), value)
	if err != nil {
		return errcode.APPROVAL002
	}
	rows, err := s.store.InTenant(tx)
	if err != nil {
		return err
	}
	token, err := rows.ConfirmationByMAC(ctx, mac)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	if err := checkToken(ctx, rows, token, now); err != nil {
		return err
	}
	if !matchesConfirmation(token, plan, generation, changes) {
		return errcode.APPROVAL002
	}
	consumed, err := rows.ConsumeConfirmation(ctx, token.ID, plan.ID, now)
	if err != nil {
		return err
	}
	if !consumed {
		return errcode.APPROVAL003
	}
	return nil
}

func matchesConfirmation(token TokenRecord, plan model.ChangePlan, generation work.Generation, changes int) bool {
	if token.Kind != TokenConfirmation || token.Scope != plan.Scope ||
		token.PolicyGeneration != generation || token.Risk != plan.Risk {
		return false
	}
	switch plan.Risk {
	case model.RiskRead, model.RiskSafe, model.RiskChange:
		return false
	case model.RiskSensitive:
		return changes > 0 && changes <= token.MaxChanges
	case model.RiskDestructive:
		return token.PlanID == plan.ID && token.PlanDigest == plan.Digest
	default:
		return false
	}
}

func tokenAudit(ctx context.Context, tx ports.TenantTx, rows TenantRows, action model.Action) error {
	if tx.Session().TraceID() == (model.RequestID{}) {
		return errcode.REQ006
	}
	return rows.AppendTokenAudit(ctx, ports.AuditRecord{
		SubjectID: tx.Session().PrincipalID(), RequestID: tx.Session().TraceID(), Action: action,
	})
}
