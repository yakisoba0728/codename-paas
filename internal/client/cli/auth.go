package cli

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

func sessionCommand(id string) bool { return id == "startLogin" || id == "reauthenticate" }

func (s *session) authenticate(ctx context.Context, api client.ClientInterface, op operation, saved SavedContext, link Connection, body []byte, guard protector) error {
	var session client.SessionStatus
	var token string
	var exposed bool
	if op.ID == "startLogin" {
		issued, err := s.loginJSON(ctx, api, body, guard)
		if err != nil {
			return err
		}
		token, session, exposed = issued.SessionToken, issued.Session, issued.PublicExposure
	} else {
		issued, err := s.reauthenticate(ctx, api, body, guard)
		if err != nil {
			return err
		}
		token, exposed = issued.SessionToken, issued.PublicExposure
		session = client.SessionStatus{SubjectRef: issued.SubjectRef, ExpiresAt: issued.ExpiresAt, MfaVerified: issued.MfaVerified}
	}
	if !strings.HasPrefix(token, "cdn_session_") || len(token) <= len("cdn_session_") || !nonzeroID(session.SubjectRef) || session.ExpiresAt.IsZero() {
		return issue(errcode.PLATFORM001, "response", "")
	}
	credential := secretvalue.New([]byte(token))
	defer credential.Destroy()
	if err := s.SaveSession(ctx, saved, link, credential); err != nil {
		return issue(errcode.AUTH001, "credential", "")
	}
	value := struct {
		client.SessionStatus
		PublicExposure bool `json:"publicExposure"`
	}{session, exposed}
	encoded, err := json.Marshal(value)
	if err != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return s.show(encoded, append(guard, token))
}

func (s *session) loginJSON(ctx context.Context, api client.ClientInterface, data []byte, guard protector) (client.SessionIssued, error) {
	var input struct {
		client.LoginInput
		TOTP         *string `json:"totp"`
		RecoveryCode *string `json:"recoveryCode"`
	}
	if json.Unmarshal(data, &input) != nil || input.Account == "" || input.Password == nil ||
		(input.TOTP == nil) == (input.RecoveryCode == nil) {
		return client.SessionIssued{}, issue(errcode.CLI001, "body", "--from-stdin")
	}
	guard = append(guard, *input.Password)
	response, err := api.StartLogin(ctx, &client.StartLoginParams{AcceptLanguage: &s.language}, input.LoginInput)
	if err != nil {
		return client.SessionIssued{}, executionError(err)
	}
	challenge, err := credentialResponse[client.MFAChallenge](
		reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard,
	)
	if err != nil {
		return client.SessionIssued{}, err
	}
	if challenge.ChallengeToken == "" {
		return client.SessionIssued{}, issue(errcode.PLATFORM001, "response", "")
	}
	guard = append(guard, challenge.ChallengeToken)
	if input.TOTP != nil {
		guard = append(guard, *input.TOTP)
	} else {
		guard = append(guard, *input.RecoveryCode)
	}
	response, err = api.FinishLogin(ctx, &client.FinishLoginParams{AcceptLanguage: &s.language},
		client.MFAInput{ChallengeToken: &challenge.ChallengeToken, Totp: input.TOTP, RecoveryCode: input.RecoveryCode})
	if err != nil {
		return client.SessionIssued{}, executionError(err)
	}
	return credentialResponse[client.SessionIssued](reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
}

func (s *session) reauthenticate(ctx context.Context, api client.ClientInterface, data []byte, guard protector) (client.SessionRotated, error) {
	var input client.ReauthInput
	if json.Unmarshal(data, &input) != nil || input.Password == nil || input.Totp == nil {
		return client.SessionRotated{}, issue(errcode.CLI001, "body", "--from-stdin")
	}
	response, err := api.Reauthenticate(ctx, &client.ReauthenticateParams{AcceptLanguage: &s.language}, input)
	if err != nil {
		return client.SessionRotated{}, executionError(err)
	}
	return credentialResponse[client.SessionRotated](
		reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, append(guard, *input.Password, *input.Totp),
	)
}

func credentialResponse[T any](response reply, guard protector) (T, error) {
	var decoded T
	data, err := readJSONBody(response, guard)
	defer clear(data)
	if err != nil {
		return decoded, err
	}
	if json.Unmarshal(data, &decoded) != nil {
		return decoded, issue(errcode.PLATFORM001, "response", "")
	}
	return decoded, nil
}
