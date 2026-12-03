package identity

import (
	"context"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Login struct {
	Token     secretvalue.Value
	ExpiresAt time.Time
}

func (s *Service) BeginLogin(ctx context.Context, account string, password secretvalue.Value) (Login, error) {
	return s.BeginLoginFrom(ctx, account, password, netip.Addr{})
}

func (s *Service) BeginLoginFrom(ctx context.Context, account string, password secretvalue.Value, source netip.Addr) (Login, error) {
	user, err := s.authenticatePassword(ctx, account, password, source)
	if err != nil {
		return Login{}, err
	}
	const action = "startLogin"
	id, err := s.newID()
	if err != nil {
		return Login{}, err
	}
	token, mac := s.credential(loginPrefix)
	challenge := LoginChallenge{ID: model.ChallengeID(id), MAC: mac, UserID: user.ID, Generation: user.CredentialGeneration}
	err = s.mutate(ctx, action, user.ID, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		return user.ID, s.saveLogin(ctx, rows, &challenge)
	})
	if err != nil {
		token.Destroy()
		return Login{}, err
	}
	return Login{Token: token, ExpiresAt: challenge.ExpiresAt}, nil
}

func (s *Service) authenticatePassword(ctx context.Context, account string, password secretvalue.Value, source netip.Addr) (User, error) {
	const action = "startLogin"
	var user User
	allowed := s.loginAllowed(account, source)
	if validAccount(account) {
		err := s.store.InIdentityTx(ctx, s.installation, func(ctx context.Context, rows Rows) error {
			var loadErr error
			user, loadErr = rows.UserByName(ctx, account)
			return loadErr
		})
		if err != nil {
			return User{}, err
		}
	} else if allowed {
		return User{}, s.reject(ctx, action, user.ID, errcode.AUTH001)
	}
	registered := user.ID != (model.SubjectID{}) && !user.Disabled
	accountAllowed := registered && s.accountLoginAllowed(account, source)
	if !allowed || (registered && !accountAllowed) {
		return s.authenticateThrottled(ctx, user, password, accountAllowed)
	}
	slots := s.loginWork
	if registered {
		slots = s.accountWork
	}
	if err := s.checkPassword(ctx, slots, user, password); err != nil {
		return User{}, s.reject(ctx, action, user.ID, err)
	}
	return user, nil
}

const throttledLoginDelay = time.Second

func (s *Service) authenticateThrottled(ctx context.Context, user User, password secretvalue.Value, accountAllowed bool) (User, error) {
	deadline, cancel := context.WithTimeout(ctx, throttledLoginDelay)
	defer cancel()
	if accountAllowed {
		// Reserve password work for known accounts while releasing all quota denials on the same deadline.
		verified := make(chan error, 1)
		go func() { verified <- s.checkPassword(deadline, s.accountWork, user, password) }()
		select {
		case err := <-verified:
			if err == nil && deadline.Err() == nil {
				return user, nil
			}
		case <-deadline.Done():
		}
	}
	<-deadline.Done()
	if err := ctx.Err(); err != nil {
		return User{}, errcode.New(errcode.PLATFORM002, err)
	}
	return User{}, s.sampleThrottle(ctx, "startLogin", model.SubjectID{}, errcode.AUTH004)
}

func (s *Service) checkPassword(ctx context.Context, slots chan struct{}, user User, password secretvalue.Value) error {
	phc := user.PasswordPHC
	if user.ID == (model.SubjectID{}) || user.Disabled {
		phc = s.dummyPHC
	}
	return withPassword(ctx, slots, func() error {
		if !verifyPassword(password, phc) || user.ID == (model.SubjectID{}) || user.Disabled {
			return errcode.AUTH001
		}
		return nil
	})
}

func (s *Service) saveLogin(ctx context.Context, rows Rows, challenge *LoginChallenge) error {
	user, err := rows.User(ctx, challenge.UserID)
	if err != nil {
		return err
	}
	if !active(user, challenge.Generation) {
		return errcode.AUTH001
	}
	challenge.TrustGeneration, err = rows.TrustGeneration(ctx)
	if err != nil {
		return err
	}
	if challenge.TrustGeneration == 0 {
		return errcode.PLATFORM001
	}
	challenge.ExpiresAt = s.clock.Now().Add(challengeTTL)
	return rows.InsertLoginChallenge(ctx, *challenge)
}

type Factor uint8

const (
	TOTP Factor = iota + 1
	RecoveryCode
)

type IssuedSession struct {
	Session ports.HumanSession
	Token   secretvalue.Value
}

func (s *Service) FinishLogin(ctx context.Context, challengeToken secretvalue.Value, factor Factor, evidence secretvalue.Value) (IssuedSession, error) {
	action := model.Action("finishLogin")
	if factor == RecoveryCode {
		action = "recoverAccount"
	}
	mac, err := s.credentialMAC(loginPrefix, challengeToken)
	if err != nil {
		return IssuedSession{}, s.reject(ctx, action, model.SubjectID{}, err)
	}
	return s.issueSession(ctx, action, func(ctx context.Context, rows Rows, session *Session) error {
		return s.completeLogin(ctx, rows, session, mac, factor, evidence)
	})
}

func (s *Service) completeLogin(ctx context.Context, rows Rows, session *Session, mac work.Digest, factor Factor, evidence secretvalue.Value) error {
	challenge, err := rows.LoginChallenge(ctx, mac)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	if challenge.UserID == (model.SubjectID{}) || !challenge.ExpiresAt.After(now) {
		return errcode.AUTH001
	}
	if !s.allowSubject(&s.challengeAttempts, challenge.UserID[:]) {
		return errcode.AUTH004
	}
	if err := checkTrust(ctx, rows, challenge.TrustGeneration); err != nil {
		return err
	}
	user, err := rows.User(ctx, challenge.UserID)
	if err != nil {
		return err
	}
	if !active(user, challenge.Generation) {
		return errcode.AUTH001
	}
	if err := s.verifyLoginFactor(ctx, rows, &user, factor, evidence, now); err != nil {
		return err
	}
	if err := rows.DeleteLoginChallenge(ctx, challenge.ID); err != nil {
		return err
	}
	session.Subject = user.ID
	session.AuthenticatedAt = now
	session.RecentMFAAt = now
	session.LastSeenAt = now
	session.ExpiresAt = now.Add(sessionTTL)
	session.CredentialGeneration = user.CredentialGeneration
	session.TrustGeneration = challenge.TrustGeneration
	return nil
}

func active(user User, generation work.Generation) bool {
	return user.ID != (model.SubjectID{}) && !user.Disabled && generation != 0 && user.CredentialGeneration == generation
}

func (s *Service) verifyLoginFactor(ctx context.Context, rows Rows, user *User, factor Factor, evidence secretvalue.Value, now time.Time) error {
	switch factor {
	case TOTP:
		step, err := s.totpStep(*user, evidence, now)
		if err != nil {
			return err
		}
		user.LastTOTPStep = step
	case RecoveryCode:
		mac, err := s.credentialMAC(recoveryPrefix, evidence, user.ID[:])
		if err != nil {
			return errcode.AUTH003
		}
		used, err := rows.ConsumeRecoveryCode(ctx, user.ID, mac, now)
		if err != nil {
			return err
		}
		if !used {
			return errcode.AUTH003
		}
		if err := bumpGeneration(user); err != nil {
			return err
		}
	default:
		return errcode.AUTH003
	}
	return rows.UpdateUser(ctx, *user)
}

func bumpGeneration(user *User) error {
	// PostgreSQL stores credential generations as signed bigint.
	if user.CredentialGeneration == 0 || user.CredentialGeneration >= 1<<63-1 {
		return errcode.PLATFORM001
	}
	user.CredentialGeneration++
	return nil
}

func (s *Service) issueSession(ctx context.Context, action model.Action, prepare func(context.Context, Rows, *Session) error) (IssuedSession, error) {
	id, err := s.newID()
	if err != nil {
		return IssuedSession{}, err
	}
	token, mac := s.credential(sessionPrefix)
	session := Session{HumanSession: ports.HumanSession{ID: id}, MAC: mac}
	err = s.mutate(ctx, action, model.SubjectID{}, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		if err := prepare(ctx, rows, &session); err != nil {
			return model.SubjectID{}, err
		}
		return session.Subject, rows.InsertSession(ctx, session)
	})
	if err != nil {
		token.Destroy()
		return IssuedSession{}, err
	}
	return IssuedSession{Session: session.HumanSession, Token: token}, nil
}

type userReader interface {
	trustReader
	User(context.Context, model.SubjectID) (User, error)
}

func checkSession(ctx context.Context, rows userReader, session Session, now time.Time) (User, error) {
	switch {
	case session.ID == (work.ID{}) || session.Subject == (model.SubjectID{}):
		return User{}, rejectedCredential("unknown")
	case session.Revoked:
		// Revocation outranks expiry: later use of the credential stays attributed to it.
		return User{}, revokedCredential(session.ID, work.ID{}, session.Subject)
	case !session.ExpiresAt.After(now) || !session.LastSeenAt.Add(idleTTL).After(now):
		return User{}, rejectedCredential("expired")
	}
	if err := checkTrust(ctx, rows, session.TrustGeneration); err != nil {
		if errcode.Of(err) == errcode.AUTH001 {
			return User{}, revokedCredential(session.ID, work.ID{}, session.Subject)
		}
		return User{}, err
	}
	user, err := rows.User(ctx, session.Subject)
	if err != nil {
		return User{}, err
	}
	if user.Disabled {
		return User{}, inactiveCredential(session.ID, work.ID{}, session.Subject)
	}
	if user.ID != session.Subject || !active(user, session.CredentialGeneration) {
		return User{}, revokedCredential(session.ID, work.ID{}, session.Subject)
	}
	return user, nil
}

func (s *Service) AuthenticateSession(ctx context.Context, token secretvalue.Value) (ports.HumanSession, error) {
	mac, err := s.credentialMAC(sessionPrefix, token)
	if err != nil {
		return ports.HumanSession{}, rejectedCredential("malformed")
	}
	var session Session
	err = s.store.InIdentityTx(ctx, s.installation, func(ctx context.Context, rows Rows) error {
		var loadErr error
		session, loadErr = rows.SessionByMAC(ctx, mac)
		if loadErr != nil {
			return loadErr
		}
		now := s.clock.Now()
		if _, err := checkSession(ctx, rows, session, now); err != nil {
			return err
		}
		if now.After(session.LastSeenAt) {
			session.LastSeenAt = now
			return rows.UpdateSession(ctx, session)
		}
		return nil
	})
	if err != nil {
		return ports.HumanSession{}, err
	}
	return session.HumanSession, nil
}

func (s *Service) RotateSession(ctx context.Context, token secretvalue.Value) (IssuedSession, error) {
	return s.rotateSession(ctx, "refreshSession", token, nil)
}

func (s *Service) Reauthenticate(ctx context.Context, session ports.HumanSession, token, password, evidence secretvalue.Value) (IssuedSession, error) {
	const action = "reauthenticate"
	var user User
	err := s.store.InIdentityTx(ctx, s.installation, func(ctx context.Context, rows Rows) error {
		var loadErr error
		user, loadErr = liveSession(ctx, rows, session, s.clock.Now())
		return loadErr
	})
	if err != nil {
		return IssuedSession{}, s.reject(ctx, action, session.Subject, err)
	}
	if !s.allowSubject(&s.sessionAttempts, session.ID[:]) {
		return IssuedSession{}, s.sampleThrottle(ctx, action, session.Subject, errcode.AUTH004)
	}
	if err := s.checkPassword(ctx, s.passwordWork, user, password); err != nil {
		return IssuedSession{}, s.reject(ctx, action, session.Subject, err)
	}
	return s.rotateSession(ctx, action, token, func(ctx context.Context, rows Rows, old Session, current User, now time.Time) error {
		if old.ID != session.ID || current.ID != user.ID || current.CredentialGeneration != user.CredentialGeneration {
			return errcode.AUTH001
		}
		return s.verifyLoginFactor(ctx, rows, &current, TOTP, evidence, now)
	})
}

type rotationCheck func(context.Context, Rows, Session, User, time.Time) error

func (s *Service) rotateSession(ctx context.Context, action model.Action, token secretvalue.Value, check rotationCheck) (IssuedSession, error) {
	mac, err := s.credentialMAC(sessionPrefix, token)
	if err != nil {
		return IssuedSession{}, s.reject(ctx, action, model.SubjectID{}, err)
	}
	return s.issueSession(ctx, action, func(ctx context.Context, rows Rows, next *Session) error {
		old, err := rows.SessionByMAC(ctx, mac)
		if err != nil {
			return err
		}
		now := s.clock.Now()
		user, err := checkSession(ctx, rows, old, now)
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(ctx, rows, old, user, now); err != nil {
				return err
			}
		}
		replacement := old
		if check != nil {
			replacement.RecentMFAAt = now
		}
		replacement.ID = next.ID
		replacement.MAC = next.MAC
		if now.After(replacement.LastSeenAt) {
			replacement.LastSeenAt = now
		}
		*next = replacement
		old.Revoked = true
		return rows.UpdateSession(ctx, old)
	})
}

func (s *Service) RevokeSession(ctx context.Context, token secretvalue.Value) error {
	const action = "logout"
	mac, err := s.credentialMAC(sessionPrefix, token)
	if err != nil {
		return s.reject(ctx, action, model.SubjectID{}, err)
	}
	return s.mutate(ctx, action, model.SubjectID{}, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		session, err := rows.SessionByMAC(ctx, mac)
		if err != nil {
			return model.SubjectID{}, err
		}
		if _, err := checkSession(ctx, rows, session, s.clock.Now()); err != nil {
			return model.SubjectID{}, err
		}
		session.Revoked = true
		return session.Subject, rows.UpdateSession(ctx, session)
	})
}

// InvalidateCredentialsInTx joins an already-authorized account or membership change to its revocation.
func (s *Service) InvalidateCredentialsInTx(ctx context.Context, rows Rows, subject model.SubjectID) error {
	user, err := rows.User(ctx, subject)
	if err != nil {
		return err
	}
	if user.ID == (model.SubjectID{}) || user.ID != subject {
		return errcode.RES001
	}
	if err := bumpGeneration(&user); err != nil {
		return err
	}
	if err := rows.UpdateUser(ctx, user); err != nil {
		return err
	}
	return s.record(ctx, rows, subject, "revokeSubjectCredentials", "")
}
