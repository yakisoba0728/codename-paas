package identity

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"net/url"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
)

func (s *Service) bootstrapOperator(action model.InstallAction) bool {
	return action.Valid() && action.InstallationID() == s.installation &&
		action.Purpose() == model.InstallBootstrap && action.Subject().Kind() == model.SubjectHuman
}

func (s *Service) IssueBootstrapToken(ctx context.Context, actor model.InstallAction) (secretvalue.Value, error) {
	const action = "issueBootstrapToken"
	if !s.bootstrapOperator(actor) {
		return secretvalue.Value{}, s.reject(ctx, action, model.SubjectID{}, errcode.AUTH002)
	}
	value, mac := s.credential(bootstrapPrefix)
	err := s.mutate(ctx, action, actor.Subject().ID(), func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		if err := requireNoOwner(ctx, rows); err != nil {
			return model.SubjectID{}, err
		}
		return actor.Subject().ID(), rows.ReplaceBootstrapToken(ctx, BootstrapToken{MAC: mac, ExpiresAt: s.clock.Now().Add(bootstrapTTL)})
	})
	if err != nil {
		value.Destroy()
		return secretvalue.Value{}, err
	}
	return value, nil
}

type Setup struct {
	ID        model.ChallengeID
	ExpiresAt time.Time
	TOTPURI   secretvalue.Value
}

func (s *Service) BeginBootstrap(ctx context.Context, actor model.InstallAction, token, password secretvalue.Value, account string) (Setup, error) {
	const action = "bootstrapBegin"
	if !s.bootstrapOperator(actor) {
		return Setup{}, s.reject(ctx, action, model.SubjectID{}, errcode.AUTH002)
	}
	subject := actor.Subject().ID()
	if !s.allowSubject(&s.bootstrapAttempts, subject[:]) {
		return Setup{}, s.sampleThrottle(ctx, action, subject, errcode.AUTH004)
	}
	if !validAccount(account) {
		return Setup{}, s.reject(ctx, action, subject, errcode.REQ006)
	}
	mac, err := s.credentialMAC(bootstrapPrefix, token)
	if err != nil {
		return Setup{}, s.reject(ctx, action, subject, err)
	}
	var phc string
	err = withPassword(ctx, s.passwordWork, func() error {
		var hashErr error
		phc, hashErr = passwordHash(password)
		return hashErr
	})
	if err != nil {
		return Setup{}, s.reject(ctx, action, subject, err)
	}
	id, err := s.newID()
	if err != nil {
		return Setup{}, err
	}
	user := User{ID: model.SubjectID(id), Account: account, PasswordPHC: phc, CredentialGeneration: 1}
	var key [totpKeySize]byte
	rand.Read(key[:])
	defer clear(key[:])
	nonce := make([]byte, s.sealer.NonceSize())
	rand.Read(nonce)
	user.TOTPCiphertext = s.sealer.Seal(nonce, nonce, key[:], s.userAAD(user))
	challenge := LoginChallenge{ID: model.ChallengeID(id), MAC: s.mac("setup", mac[:], subject[:]), SetupUser: user}
	err = s.mutate(ctx, action, subject, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		return subject, s.saveSetup(ctx, rows, &challenge, mac)
	})
	if err != nil {
		return Setup{}, err
	}
	return Setup{ID: challenge.ID, ExpiresAt: challenge.ExpiresAt, TOTPURI: setupURI(account, key[:])}, nil
}

func requireNoOwner(ctx context.Context, rows Rows) error {
	exists, err := rows.HasOwner(ctx)
	if err != nil {
		return err
	}
	if exists {
		return errcode.AUTH002
	}
	return nil
}

func (s *Service) saveSetup(ctx context.Context, rows Rows, challenge *LoginChallenge, mac work.Digest) error {
	if err := requireNoOwner(ctx, rows); err != nil {
		return err
	}
	now := s.clock.Now()
	consumed, err := rows.ConsumeBootstrapToken(ctx, mac, now)
	if err != nil {
		return err
	}
	if !consumed {
		return errcode.AUTH001
	}
	challenge.TrustGeneration, err = rows.TrustGeneration(ctx)
	if err != nil {
		return err
	}
	if challenge.TrustGeneration == 0 {
		return errcode.PLATFORM001
	}
	challenge.ExpiresAt = now.Add(challengeTTL)
	return rows.InsertLoginChallenge(ctx, *challenge)
}

func setupURI(account string, key []byte) secretvalue.Value {
	query := url.Values{
		"secret": {base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)},
		"issuer": {"Codename"},
	}
	uri := url.URL{Scheme: "otpauth", Host: "totp", Path: "/Codename:" + account, RawQuery: query.Encode()}
	return secretvalue.New([]byte(uri.String()))
}

type BootstrapResult struct {
	Subject       model.SubjectID
	RecoveryCodes []secretvalue.Value
}

func (s *Service) CompleteBootstrap(ctx context.Context, actor model.InstallAction, token secretvalue.Value, id model.ChallengeID, evidence secretvalue.Value) (BootstrapResult, error) {
	const action = "bootstrapComplete"
	if !s.bootstrapOperator(actor) {
		return BootstrapResult{}, s.reject(ctx, action, model.SubjectID{}, errcode.AUTH002)
	}
	subject := actor.Subject().ID()
	if !s.allowSubject(&s.bootstrapAttempts, subject[:]) {
		return BootstrapResult{}, s.sampleThrottle(ctx, action, subject, errcode.AUTH004)
	}
	mac, err := s.credentialMAC(bootstrapPrefix, token)
	if err != nil {
		return BootstrapResult{}, s.reject(ctx, action, subject, err)
	}
	binding := s.mac("setup", mac[:], subject[:])
	var result BootstrapResult
	err = s.mutate(ctx, action, subject, func(ctx context.Context, rows Rows) (model.SubjectID, error) {
		var completeErr error
		result, completeErr = s.createOwner(ctx, rows, id, binding, evidence)
		return result.Subject, completeErr
	})
	if err != nil {
		for _, code := range result.RecoveryCodes {
			code.Destroy()
		}
		return BootstrapResult{}, err
	}
	return result, nil
}

func (s *Service) createOwner(ctx context.Context, rows Rows, id model.ChallengeID, binding work.Digest, evidence secretvalue.Value) (BootstrapResult, error) {
	if err := requireNoOwner(ctx, rows); err != nil {
		return BootstrapResult{}, err
	}
	challenge, err := rows.SetupChallenge(ctx, id)
	if err != nil {
		return BootstrapResult{}, err
	}
	now := s.clock.Now()
	if challenge.SetupUser.ID == (model.SubjectID{}) || !challenge.ExpiresAt.After(now) || challenge.MAC != binding {
		return BootstrapResult{}, errcode.AUTH001
	}
	if err := checkTrust(ctx, rows, challenge.TrustGeneration); err != nil {
		return BootstrapResult{}, err
	}
	user := challenge.SetupUser
	user.LastTOTPStep, err = s.totpStep(user, evidence, now)
	if err != nil {
		return BootstrapResult{}, err
	}
	result := BootstrapResult{Subject: user.ID, RecoveryCodes: make([]secretvalue.Value, 10)}
	macs := make([]work.Digest, len(result.RecoveryCodes))
	for i := range macs {
		result.RecoveryCodes[i], macs[i] = s.credential(recoveryPrefix, user.ID[:])
	}
	if err := rows.CreateOwner(ctx, user, macs); err != nil {
		return result, err
	}
	return result, rows.DeleteLoginChallenge(ctx, id)
}

type trustReader interface {
	TrustGeneration(context.Context) (work.Generation, error)
}

func checkTrust(ctx context.Context, rows trustReader, expected work.Generation) error {
	generation, err := rows.TrustGeneration(ctx)
	if err != nil {
		return err
	}
	if generation == 0 || generation != expected {
		return errcode.AUTH001
	}
	return nil
}
