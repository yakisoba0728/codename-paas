package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/spf13/cobra"
)

func (s *session) addHumanCommands(ctx context.Context, root *cobra.Command) {
	for _, name := range []string{"auth login", "login", "auth reauth"} {
		cmd := ensureCommand(root, name)
		login := name != "auth reauth"
		cmd.Hidden = false
		if cmd.Flags().Lookup("from-stdin") == nil {
			cmd.Flags().Bool("from-stdin", false, s.message("Read credentials as separate lines from stdin", "표준 입력에서 자격을 한 줄씩 읽기"))
		}
		if login {
			cmd.Flags().String("account", "", s.message("Account name", "계정 이름"))
			cmd.Flags().Bool("recovery-code", false, s.message("Use a recovery code", "복구 코드 사용"))
		} else {
			cmd.Flags().String("step-up", "", s.message("JSON file containing the action intent", "동작 의도가 담긴 JSON 파일"))
			if cmd.Flags().Lookup("proof-file") == nil {
				cmd.Flags().String("proof-file", "", s.message("New private file for the one-time proof", "일회 증명을 저장할 새 비공개 파일"))
			}
		}
		existing := cmd.RunE
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if existing != nil && !cmd.Flags().Changed("account") && !cmd.Flags().Changed("step-up") {
				return existing(cmd, args)
			}
			return s.human(ctx, cmd, login)
		}
	}
}

func (s *session) human(ctx context.Context, cmd *cobra.Command, login bool) error {
	saved, err := s.selected(ctx)
	if err != nil {
		return err
	}
	if err := s.setOutput(saved.Output); err != nil {
		return err
	}
	intent, _ := cmd.Flags().GetString("step-up")
	proofFile, _ := cmd.Flags().GetString("proof-file")
	account, _ := cmd.Flags().GetString("account")
	if login && account == "" || (intent == "") != (proofFile == "") {
		return issue(errcode.CLI001, "arguments", "")
	}
	if intent == "" && s.SaveSession == nil {
		return issue(errcode.AUTH001, "credential", "")
	}
	connection := s.connect
	if login {
		connection = func(_ context.Context, saved SavedContext, scopes map[string]string, accept string) (Connection, error) {
			return s.target(saved, scopes, accept)
		}
	}
	link, err := connection(ctx, saved, s.scopes(saved), jsonType)
	if err != nil {
		return err
	}
	defer link.Credential.Destroy()
	if s.NewClient == nil {
		return issue(errcode.PLATFORM001, "connection", "")
	}
	api, err := s.NewClient(ctx, link)
	if err != nil || api == nil {
		return issue(errcode.PLATFORM001, "connection", "")
	}
	read := s.secretReader(cmd)
	guard := guardFor(link)
	if intent != "" {
		return s.issueProof(ctx, api, intent, proofFile, read, guard)
	}
	password, err := read(s.message("Password", "비밀번호"))
	if err != nil {
		return err
	}
	guard = append(guard, password)
	if login {
		return s.login(ctx, cmd, api, saved, link, account, password, read, guard)
	}
	totp, err := read(s.message("TOTP code", "TOTP 코드"))
	if err != nil {
		return err
	}
	response, callErr := api.Reauthenticate(ctx, &client.ReauthenticateParams{AcceptLanguage: &s.language}, client.ReauthInput{Password: &password, Totp: &totp})
	if callErr != nil {
		return executionError(callErr)
	}
	var rotated client.SessionRotated
	if err := decodeIssued(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, append(guard, totp), &rotated); err != nil {
		return err
	}
	if rotated.PublicExposure {
		s.warnPublic()
	}
	return s.saveSession(ctx, saved, link, rotated.SessionToken, map[string]any{
		"subjectRef": rotated.SubjectRef, "expiresAt": rotated.ExpiresAt, "mfaVerified": rotated.MfaVerified,
		"publicExposure": rotated.PublicExposure,
	}, guard)
}

func (s *session) login(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, saved SavedContext, link Connection, account, password string, read func(string) (string, error), guard protector) error {
	response, callErr := api.StartLogin(ctx, &client.StartLoginParams{AcceptLanguage: &s.language}, client.LoginInput{Account: account, Password: &password})
	if callErr != nil {
		return executionError(callErr)
	}
	var challenge client.MFAChallenge
	if err := decodeIssued(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard, &challenge); err != nil {
		return err
	}
	if challenge.PublicExposure {
		s.warnPublic()
	}
	recovery, _ := cmd.Flags().GetBool("recovery-code")
	prompt := s.message("TOTP code", "TOTP 코드")
	if recovery {
		prompt = s.message("Recovery code", "복구 코드")
	}
	code, err := read(prompt)
	if err != nil {
		return err
	}
	body := client.MFAInput{ChallengeToken: &challenge.ChallengeToken, Totp: &code}
	if recovery {
		body.Totp, body.RecoveryCode = nil, &code
	}
	guard = append(guard, code, challenge.ChallengeToken)
	response, callErr = api.FinishLogin(ctx, &client.FinishLoginParams{AcceptLanguage: &s.language}, body)
	if callErr != nil {
		return executionError(callErr)
	}
	var issued client.SessionIssued
	if err := decodeIssued(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard, &issued); err != nil {
		return err
	}
	return s.saveSession(ctx, saved, link, issued.SessionToken, map[string]any{
		"session": issued.Session, "publicExposure": issued.PublicExposure,
	}, guard)
}

func (s *session) secretReader(cmd *cobra.Command) func(string) (string, error) {
	fromStdin, _ := cmd.Flags().GetBool("from-stdin")
	reader := bufio.NewReaderSize(cmd.InOrStdin(), 4096)
	return func(prompt string) (string, error) {
		var value []byte
		var err error
		switch {
		case fromStdin:
			value, err = reader.ReadSlice('\n')
			if errors.Is(err, io.EOF) {
				err = nil
			}
		case s.promptEnabled() && s.ReadSecret != nil:
			value, err = s.ReadSecret(prompt)
		default:
			return "", issue(errcode.AUTH003, "mfa", "")
		}
		defer clear(value)
		text := strings.TrimSuffix(strings.TrimSuffix(string(value), "\n"), "\r")
		if err != nil || text == "" || len(text) > 4096 {
			return "", issue(errcode.AUTH003, "mfa", "")
		}
		return text, nil
	}
}

func (s *session) issueProof(ctx context.Context, api client.ClientInterface, path, output string, read func(string) (string, error), guard protector) error {
	intent, err := readRequestFile(path, "--step-up")
	if err != nil {
		return err
	}
	defer clear(intent)
	response, callErr := api.StartStepUpWithBody(ctx, &client.StartStepUpParams{AcceptLanguage: &s.language}, jsonType, bytes.NewReader(intent))
	if callErr != nil {
		return executionError(callErr)
	}
	var challenge client.StepUpChallenge
	if err := decodeIssued(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard, &challenge); err != nil {
		return err
	}
	totp, err := read(s.message("TOTP code", "TOTP 코드"))
	if err != nil {
		return err
	}
	response, callErr = api.FinishStepUp(ctx, &client.FinishStepUpParams{AcceptLanguage: &s.language}, client.StepUpProofInput{ChallengeId: challenge.ChallengeId, Totp: &totp})
	if callErr != nil {
		return executionError(callErr)
	}
	var issued client.StepUpProofIssued
	if err := decodeIssued(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, append(guard, totp), &issued); err != nil {
		return err
	}
	if !stepUpPattern.MatchString(issued.Proof) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if err := writeProof(output, issued.Proof); err != nil {
		return err
	}
	return s.writeValue(map[string]any{"expiresAt": issued.ExpiresAt}, guard)
}

func writeProof(output, proof string) error {
	root, err := os.OpenRoot(filepath.Dir(output))
	if err != nil {
		return issue(errcode.CLI001, "invalid", "--proof-file")
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(output)
	target, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return issue(errcode.CLI001, "invalid", "--proof-file")
	}
	_, writeErr := fmt.Fprintln(target, proof)
	closeErr := target.Close()
	if writeErr != nil || closeErr != nil {
		_ = root.Remove(name)
		return issue(errcode.PLATFORM001, "response", "")
	}
	return nil
}

func decodeIssued(response reply, guard protector, target any) error {
	defer func() { _ = response.body.Close() }()
	if response.status < 200 || response.status >= 300 {
		return readProblem(response, guard)
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(response.body, limit+1))
	defer clear(data)
	if media(response.mime) != jsonType || err != nil || len(data) > limit || json.Unmarshal(data, target) != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return nil
}

func (s *session) saveSession(ctx context.Context, saved SavedContext, link Connection, raw string, status any, guard protector) error {
	value := secretvalue.New([]byte(raw))
	defer value.Destroy()
	if !strings.HasPrefix(raw, "cdn_session_") || s.SaveSession(ctx, saved, link, value) != nil {
		return issue(errcode.AUTH001, "credential", "")
	}
	return s.writeValue(status, append(guard, raw))
}

func (s *session) tokenIssued(ctx context.Context, cmd *cobra.Command, link Connection, response reply, guard protector) error {
	var issued client.TokenIssued
	if err := decodeIssued(response, guard, &issued); err != nil {
		return err
	}
	ref, _ := cmd.Flags().GetString("credential-ref")
	value := secretvalue.New([]byte(issued.Token))
	defer value.Destroy()
	if issued.Token == "" || s.SaveToken(ctx, link, ref, value) != nil {
		return issue(errcode.AUTH001, "credential", "")
	}
	if issued.PublicExposure {
		s.warnPublic()
	}
	return s.writeValue(map[string]any{
		"metadata": issued.Metadata, "publicExposure": issued.PublicExposure,
		"caFingerprint": issued.CaFingerprint, "enrollmentURL": issued.EnrollmentURL,
	}, append(guard, issued.Token))
}

func (s *session) validateTokenRequest(cmd *cobra.Command, body []byte) error {
	ref, _ := cmd.Flags().GetString("credential-ref")
	kind, _ := cmd.Flags().GetString("kind")
	var payload struct{ Kind string }
	if json.Unmarshal(body, &payload) != nil || kind == "" || kind != payload.Kind {
		return issue(errcode.CLI001, "invalid", "--kind")
	}
	if ref == "" || s.SaveToken == nil {
		return issue(errcode.CLI001, "required", "--credential-ref")
	}
	return nil
}

func (s *session) clearSavedSession(ctx context.Context, saved SavedContext) error {
	if saved.CredentialRef == "" || s.ClearSession == nil || s.Getenv("CODENAME_TOKEN") != "" {
		return nil
	}
	if err := s.ClearSession(ctx, saved); err != nil {
		return issue(errcode.AUTH001, "credential", "")
	}
	return nil
}

func (s *session) readMutationProof(cmd *cobra.Command) (string, error) {
	if cmd.Flags().Lookup("step-up-stdin") == nil {
		return "", nil
	}
	proof, err := stepUpFromStdin(cmd)
	if err != nil || proof != "" {
		return proof, err
	}
	proof, err = s.secretReader(cmd)(s.message("One-time MFA proof", "일회 MFA 증명"))
	if err != nil || !stepUpPattern.MatchString(proof) {
		return "", issue(errcode.AUTH003, "mfa", "")
	}
	return proof, nil
}
