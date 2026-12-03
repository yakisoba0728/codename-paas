package identity_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/domain/audit"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var errAudit = errors.New("audit unavailable")

type memory struct {
	mu   sync.Mutex
	rows *rows
}

type rows struct {
	generation    work.Generation
	user          identity.User
	bootstrap     identity.BootstrapToken
	logins        map[model.ChallengeID]identity.LoginChallenge
	recovery      map[work.Digest]bool
	sessions      map[work.ID]identity.Session
	steps         map[model.ChallengeID]identity.StepUp
	used          map[model.ChallengeID]bool
	tokens        map[work.ID]identity.TokenRecord
	confirmations map[work.ID]bool
	audit         []audit.IdentityEvent
	tokenAudit    []ports.AuditRecord
	failAudit     bool
}

func newStore() *memory {
	return &memory{rows: &rows{
		generation: 1, logins: make(map[model.ChallengeID]identity.LoginChallenge),
		recovery: make(map[work.Digest]bool), sessions: make(map[work.ID]identity.Session),
		steps: make(map[model.ChallengeID]identity.StepUp), used: make(map[model.ChallengeID]bool),
		tokens: make(map[work.ID]identity.TokenRecord), confirmations: make(map[work.ID]bool),
	}}
}

func (m *memory) InIdentityTx(ctx context.Context, _ work.ID, fn func(context.Context, identity.Rows) error) error {
	return m.commit(func(candidate *rows) error { return fn(ctx, candidate) })
}

func (m *memory) commit(fn func(*rows) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	candidate := *m.rows
	candidate.logins = maps.Clone(candidate.logins)
	candidate.recovery = maps.Clone(candidate.recovery)
	candidate.sessions = maps.Clone(candidate.sessions)
	candidate.steps = maps.Clone(candidate.steps)
	candidate.used = maps.Clone(candidate.used)
	candidate.tokens = maps.Clone(candidate.tokens)
	candidate.confirmations = maps.Clone(candidate.confirmations)
	candidate.audit = slices.Clone(candidate.audit)
	candidate.tokenAudit = slices.Clone(candidate.tokenAudit)
	if err := fn(&candidate); err != nil {
		return err
	}
	m.rows = &candidate
	return nil
}

type tenant struct {
	ports.TenantTx
	scope model.TenantScope
	rows  *rows
}

func (t tenant) Session() ports.RLSSession    { return t }
func (t tenant) Scope() model.TenantScope     { return t.scope }
func (t tenant) PrincipalID() model.SubjectID { return t.scope.Subject().ID() }
func (tenant) TraceID() model.RequestID       { return model.RequestID{9} }

func (*memory) InTenant(tx ports.TenantTx) (identity.TenantRows, error) { return tx.(tenant).rows, nil }

func (r *rows) TrustGeneration(context.Context) (work.Generation, error) { return r.generation, nil }
func (r *rows) HasOwner(context.Context) (bool, error)                   { return r.user.ID != (model.SubjectID{}), nil }
func (r *rows) UserByName(_ context.Context, account string) (identity.User, error) {
	if account == r.user.Account {
		return r.user, nil
	}
	return identity.User{}, nil
}

func (r *rows) User(_ context.Context, id model.SubjectID) (identity.User, error) {
	if id == r.user.ID {
		return r.user, nil
	}
	return identity.User{}, nil
}

func (r *rows) CreateOwner(_ context.Context, user identity.User, codes []work.Digest) error {
	r.user = user
	for _, code := range codes {
		r.recovery[code] = true
	}
	return nil
}

func (r *rows) UpdateUser(_ context.Context, user identity.User) error {
	r.user = user
	return nil
}

func (r *rows) ReplaceBootstrapToken(_ context.Context, token identity.BootstrapToken) error {
	r.bootstrap = token
	clear(r.logins)
	return nil
}

func (r *rows) ConsumeBootstrapToken(_ context.Context, mac work.Digest, now time.Time) (bool, error) {
	if r.bootstrap.MAC != mac || !r.bootstrap.ExpiresAt.After(now) {
		return false, nil
	}
	r.bootstrap = identity.BootstrapToken{}
	return true, nil
}

func (r *rows) InsertLoginChallenge(_ context.Context, challenge identity.LoginChallenge) error {
	r.logins[challenge.ID] = challenge
	return nil
}

func (r *rows) SetupChallenge(_ context.Context, id model.ChallengeID) (identity.LoginChallenge, error) {
	return r.logins[id], nil
}

func (r *rows) LoginChallenge(_ context.Context, mac work.Digest) (identity.LoginChallenge, error) {
	for _, challenge := range r.logins {
		if challenge.MAC == mac {
			return challenge, nil
		}
	}
	return identity.LoginChallenge{}, nil
}

func (r *rows) DeleteLoginChallenge(_ context.Context, id model.ChallengeID) error {
	delete(r.logins, id)
	return nil
}

func (r *rows) ConsumeRecoveryCode(_ context.Context, _ model.SubjectID, mac work.Digest, _ time.Time) (bool, error) {
	available := r.recovery[mac]
	delete(r.recovery, mac)
	return available, nil
}

func (r *rows) SessionByMAC(_ context.Context, mac work.Digest) (identity.Session, error) {
	for _, session := range r.sessions {
		if session.MAC == mac {
			return session, nil
		}
	}
	return identity.Session{}, nil
}

func (r *rows) Session(_ context.Context, id work.ID) (identity.Session, error) {
	return r.sessions[id], nil
}

func (r *rows) InsertSession(ctx context.Context, session identity.Session) error {
	return r.UpdateSession(ctx, session)
}

func (r *rows) UpdateSession(_ context.Context, session identity.Session) error {
	r.sessions[session.ID] = session
	return nil
}

func (r *rows) InsertStepUp(ctx context.Context, challenge identity.StepUp) error {
	return r.VerifyStepUp(ctx, challenge)
}

func (r *rows) StepUp(_ context.Context, id model.ChallengeID) (identity.StepUp, error) {
	return r.steps[id], nil
}

func (r *rows) VerifyStepUp(_ context.Context, challenge identity.StepUp) error {
	r.steps[challenge.ID] = challenge
	return nil
}

func (r *rows) StepUpByMAC(_ context.Context, mac work.Digest) (identity.StepUp, error) {
	for _, challenge := range r.steps {
		if challenge.ProofMAC == mac {
			return challenge, nil
		}
	}
	return identity.StepUp{}, nil
}

func (r *rows) ConsumeStepUp(_ context.Context, id model.ChallengeID, session work.ID, _ time.Time, _ ports.ActionIntent) (bool, error) {
	if r.used[id] || r.steps[id].SessionID != session {
		return false, nil
	}
	r.used[id] = true
	return true, nil
}

func (r *rows) AppendIdentityEvent(_ context.Context, event audit.IdentityEvent) error {
	if r.failAudit {
		return errAudit
	}
	r.audit = append(r.audit, event)
	return nil
}

func (r *rows) TokenGrant(_ context.Context, _ model.SubjectID, scope model.ScopeRef) (identity.TokenGrant, error) {
	return identity.TokenGrant{
		Scope: scope, Permissions: []string{"applications:read"}, Toolsets: []string{"read", "deploy"},
		MaxRisk: model.RiskDestructive, PolicyGeneration: 7, CanIssue: true,
	}, nil
}

func (r *rows) InsertToken(_ context.Context, token identity.TokenRecord) error {
	r.tokens[token.ID] = token
	return nil
}

func (r *rows) TokenForRevoke(_ context.Context, id work.ID) (identity.TokenRecord, error) {
	return r.tokens[id], nil
}

func (r *rows) RevokeToken(_ context.Context, id work.ID, now time.Time) error {
	token := r.tokens[id]
	token.RevokedAt = now
	r.tokens[id] = token
	return nil
}

func (r *rows) AppendTokenAudit(_ context.Context, event ports.AuditRecord) error {
	if r.failAudit {
		return errAudit
	}
	r.tokenAudit = append(r.tokenAudit, event)
	return nil
}

func (r *rows) TokenByMAC(_ context.Context, mac work.Digest) (identity.TokenRecord, error) {
	for _, token := range r.tokens {
		if token.MAC == mac {
			return token, nil
		}
	}
	return identity.TokenRecord{}, nil
}

func (r *rows) ConfirmationByMAC(ctx context.Context, mac work.Digest) (identity.TokenRecord, error) {
	return r.TokenByMAC(ctx, mac)
}

func (r *rows) ConsumeConfirmation(_ context.Context, id work.ID, _ model.PlanID, _ time.Time) (bool, error) {
	if r.confirmations[id] {
		return false, nil
	}
	r.confirmations[id] = true
	return true, nil
}
