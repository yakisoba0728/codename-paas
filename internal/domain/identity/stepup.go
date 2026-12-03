package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var _ ports.StepUpAuthenticator = (*Service)(nil)

type sessionReader interface {
	userReader
	Session(context.Context, work.ID) (Session, error)
}

func liveSession(ctx context.Context, rows sessionReader, session ports.HumanSession, now time.Time) (User, error) {
	stored, err := rows.Session(ctx, session.ID)
	if err != nil {
		return User{}, err
	}
	if stored.ID != session.ID || stored.Subject != session.Subject || !stored.ExpiresAt.Equal(session.ExpiresAt) {
		return User{}, errcode.AUTH001
	}
	return checkSession(ctx, rows, stored, now)
}

func (s *Service) Begin(ctx context.Context, session ports.HumanSession, intent ports.ActionIntent, batch []ports.Digest) (ports.StepUpChallenge, error) {
	const action = "startStepUp"
	var challenge ports.StepUpChallenge
	binding, err := s.stepUpBinding(intent, batch)
	if err != nil {
		return challenge, s.reject(ctx, action, session.Subject, err)
	}
	id, err := s.newID()
	if err != nil {
		return challenge, err
	}
	err = s.mutate(ctx, action, session.Subject, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		now := s.clock.Now()
		if _, err := liveSession(ctx, rows, session, now); err != nil {
			return session.Subject, err
		}
		if !s.allowSubject(&s.sessionAttempts, session.ID[:]) {
			return session.Subject, errcode.AUTH004
		}
		challenge = ports.StepUpChallenge{ID: model.ChallengeID(id), ExpiresAt: minTime(now.Add(challengeTTL), session.ExpiresAt)}
		return session.Subject, rows.InsertStepUp(ctx, StepUp{ID: challenge.ID, SessionID: session.ID, Binding: binding,
			ExpiresAt: challenge.ExpiresAt, Revocation: intent.Action == "revokeToken"})
	})
	if err != nil {
		return ports.StepUpChallenge{}, err
	}
	return challenge, nil
}

func (s *Service) stepUpBinding(intent ports.ActionIntent, batch []work.Digest) (work.Digest, error) {
	rule, known := policy.Lookup(intent.Action)
	if !known || !stepUpAction(intent.Action, rule) || intent.Digest == (work.Digest{}) ||
		!policy.ValidScope(intent.Resource.Scope) || intent.Resource.Scope.InstallationID != s.installation {
		return work.Digest{}, errcode.AUTH002
	}
	if len(batch) != 0 {
		if intent.Action != "approveApprovalBatch" {
			return work.Digest{}, errcode.REQ006
		}
		var err error
		intent.Digest, err = BatchDigest(intent.Digest, batch)
		if err != nil {
			return work.Digest{}, err
		}
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		return work.Digest{}, errcode.New(errcode.PLATFORM001, err)
	}
	return s.mac("step-up-intent", encoded), nil
}

func stepUpAction(action model.Action, rule policy.Rule) bool {
	return rule.Permission == "human-fresh-mfa" || action == "applyChangePlan"
}

// BatchDigest folds the server's canonical ID–digest list into the request binding used at consumption.
func BatchDigest(request work.Digest, sorted []work.Digest) (work.Digest, error) {
	if request == (work.Digest{}) || len(sorted) == 0 || len(sorted) > 10 || slices.Contains(sorted, work.Digest{}) {
		return work.Digest{}, errcode.REQ006
	}
	input := append([]byte("codename/step-up-batch/v1\x00"), request[:]...)
	for _, item := range sorted {
		input = append(input, item[:]...)
	}
	return sha256.Sum256(input), nil
}

func minTime(left, right time.Time) time.Time {
	if right.Before(left) {
		return right
	}
	return left
}

func (s *Service) Verify(ctx context.Context, session ports.HumanSession, id model.ChallengeID, evidence ports.MFAEvidence) (ports.StepUpToken, error) {
	const action = "finishStepUp"
	token, mac := s.credential(stepUpPrefix)
	err := s.mutate(ctx, action, session.Subject, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		return session.Subject, s.verifyStepUp(ctx, rows, session, id, evidence, mac)
	})
	if err != nil {
		token.Destroy()
		return ports.StepUpToken{}, err
	}
	return token, nil
}

func (s *Service) verifyStepUp(ctx context.Context, rows Rows, session ports.HumanSession, id model.ChallengeID, evidence ports.MFAEvidence, mac work.Digest) error {
	now := s.clock.Now()
	user, err := liveSession(ctx, rows, session, now)
	if err != nil {
		return err
	}
	if !s.allowSubject(&s.sessionAttempts, session.ID[:]) {
		return errcode.AUTH004
	}
	challenge, err := rows.StepUp(ctx, id)
	if err != nil {
		return err
	}
	if challenge.ID != id || id == (model.ChallengeID{}) || challenge.SessionID != session.ID ||
		!challenge.ExpiresAt.After(now) || challenge.ProofMAC != (work.Digest{}) {
		return errcode.AUTH003
	}
	user.LastTOTPStep, err = s.totpStep(user, evidence, now)
	if err != nil {
		return err
	}
	if err := rows.UpdateUser(ctx, user); err != nil {
		return err
	}
	challenge.ProofMAC = mac
	challenge.ProofExpiresAt = minTime(now.Add(stepUpTTL), session.ExpiresAt)
	return rows.VerifyStepUp(ctx, challenge)
}

func (s *Service) ConsumeInTx(ctx context.Context, tx ports.TenantTx, session ports.HumanSession, intent ports.ActionIntent, token ports.StepUpToken) (ports.StepUpReceipt, error) {
	if tx.Session().PrincipalID() != session.Subject || tx.Session().Scope().Subject().Kind() != model.SubjectHuman ||
		tx.Session().Scope().Ref() != intent.Resource.Scope {
		return ports.StepUpReceipt{}, errcode.AUTH002
	}
	binding, err := s.stepUpBinding(intent, nil)
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	mac, err := s.credentialMAC(stepUpPrefix, token)
	if err != nil {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	rows, err := s.store.InTenant(tx)
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	now := s.clock.Now()
	if _, err := liveSession(ctx, rows, session, now); err != nil {
		return ports.StepUpReceipt{}, err
	}
	return consumeStepUp(ctx, rows, session, binding, mac, now, intent)
}

func consumeStepUp(ctx context.Context, rows TenantRows, session ports.HumanSession, binding, mac work.Digest, now time.Time, intent ports.ActionIntent) (ports.StepUpReceipt, error) {
	challenge, err := rows.StepUpByMAC(ctx, mac)
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	if challenge.ID == (model.ChallengeID{}) || challenge.SessionID != session.ID ||
		challenge.Binding != binding || !challenge.ProofExpiresAt.After(now) {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	consumed, err := rows.ConsumeStepUp(ctx, challenge.ID, session.ID, now, intent)
	if err != nil {
		return ports.StepUpReceipt{}, err
	}
	if !consumed {
		return ports.StepUpReceipt{}, errcode.AUTH003
	}
	return ports.StepUpReceipt{ChallengeID: challenge.ID, ConsumedAt: now}, nil
}
