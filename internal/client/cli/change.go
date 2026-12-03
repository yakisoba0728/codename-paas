package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

var (
	keyPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	digestPattern = regexp.MustCompile(`^"sha256:[a-f0-9]{64}"$`)
	stepUpPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	secretKey     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
)

func idempotencyKey(cmd *cobra.Command) (string, error) {
	key, _ := cmd.Flags().GetString("idempotency-key")
	if !cmd.Flags().Changed("idempotency-key") {
		var random [16]byte
		_, _ = rand.Read(random[:])
		return hex.EncodeToString(random[:]), nil
	}
	if !keyPattern.MatchString(key) {
		return "", issue(errcode.CLI001, "invalid", "--idempotency-key")
	}
	return key, nil
}

func (s *session) addApplyFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("plan-id", "", s.message("Required plan ID", "필수 계획 ID"))
	flags.String("if-match", "", s.message("Strong digest of the reviewed plan", "검토한 계획의 강한 digest"))
	flags.String("approval-ref", "", s.message("Approved request ID", "승인 요청 ID"))
	flags.Bool("yes", false, s.message("Confirm a reviewed change", "검토한 변경 확인"))
	flags.String("confirm", "", s.message("Exact name of the reviewed destructive target", "검토한 파괴 대상의 정확한 이름"))
	flags.Bool("wait", true, s.message("Wait for the operation", "작업 완료 대기"))
	flags.Bool("no-wait", false, s.message("Return after acceptance", "접수 후 종료"))
	flags.Bool("step-up-stdin", false, s.message("Read a one-time step-up proof from stdin", "표준 입력에서 일회 MFA 증거 읽기"))
	flags.Duration("timeout", waitLimit, s.message("Maximum wait duration", "최대 대기 시간"))
}

func (s *session) applyRequest(cmd *cobra.Command, args []string) (request, error) {
	input, err := pathInputs(cmd, args, []string{"plan-id"}, nil)
	if err != nil {
		return request{}, err
	}
	match, _ := cmd.Flags().GetString("if-match")
	if !digestPattern.MatchString(match) {
		return request{}, issue(errcode.CLI001, "invalid", "--if-match")
	}
	yes, _ := cmd.Flags().GetBool("yes")
	confirm, _ := cmd.Flags().GetString("confirm")
	if !yes && confirm == "" && !s.canConfirm() {
		return request{}, issue(errcode.CLI001, "required", "--yes / --confirm")
	}
	if err := validateWait(cmd); err != nil {
		return request{}, err
	}
	body := client.ApplyInput{}
	if approval, _ := cmd.Flags().GetString("approval-ref"); approval != "" {
		id, err := requiredID(approval, "--approval-ref")
		if err != nil {
			return request{}, err
		}
		body.ApprovalRef = &id
	}
	input.body, err = json.Marshal(body)
	return input, err
}

func validateWait(cmd *cobra.Command) error {
	timeout, _ := cmd.Flags().GetDuration("timeout")
	noWait, _ := cmd.Flags().GetBool("no-wait")
	if timeout <= 0 || (noWait && cmd.Flags().Changed("wait")) {
		return issue(errcode.CLI001, "invalid", "--wait / --no-wait / --timeout")
	}
	return nil
}

func (s *session) apply(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, link Connection, input request, guard protector) error {
	id := input.ids[0]
	match, _ := cmd.Flags().GetString("if-match")
	key, err := idempotencyKey(cmd)
	if err != nil {
		return err
	}
	body, err := decode[client.ApplyInput](input.body)
	if err != nil {
		return err
	}
	if err := s.reviewPlan(ctx, cmd, api, id, match, link.Organization, guard); err != nil {
		return err
	}
	params := &client.ApplyChangePlanParams{IfMatch: match, IdempotencyKey: key, AcceptLanguage: &s.language}
	proof, err := stepUpFromStdin(cmd)
	if err != nil {
		return err
	}
	if proof != "" {
		params.CodenameStepUp = &proof
		guard = append(guard, proof)
	}
	response, err := api.ApplyChangePlan(ctx, id, params, body)
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	wait, _ := cmd.Flags().GetBool("wait")
	noWait, _ := cmd.Flags().GetBool("no-wait")
	if noWait || !wait {
		return s.show(data, guard)
	}
	var accepted client.Operation
	if json.Unmarshal(data, &accepted) != nil || !nonzeroID(accepted.Metadata.Uid) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return s.followAccepted(ctx, cmd, api, link, accepted.Metadata.Uid, guard)
}

func stepUpFromStdin(cmd *cobra.Command) (string, error) {
	selected, _ := cmd.Flags().GetBool("step-up-stdin")
	if !selected {
		return "", nil
	}
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 46))
	defer clear(data)
	proof := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if err != nil || !stepUpPattern.MatchString(proof) {
		return "", issue(errcode.CLI001, "invalid", "--step-up-stdin")
	}
	return proof, nil
}

func (s *session) reviewPlan(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, id client.UID, match, organization string, guard protector) error {
	response, err := api.GetChangePlan(ctx, id, &client.GetChangePlanParams{AcceptLanguage: &s.language})
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	var plan client.ChangePlan
	if json.Unmarshal(data, &plan) != nil || plan.Status == nil || plan.Metadata.Uid != id || !plan.Status.Risk.Valid() {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if plan.Metadata.Org != nil && disagrees(organization, plan.Metadata.Org.String()) {
		return issue(errcode.CLI001, "conflict", "")
	}
	if match != "\""+string(plan.Status.Digest)+"\"" {
		return issue(errcode.PLAN001, "", "")
	}
	return s.confirmPlan(ctx, cmd, api, plan, guard)
}

func (s *session) canConfirm() bool {
	return s.CanPrompt && s.ConfirmChange != nil && !s.nonInteractive && s.Getenv("CODENAME_NONINTERACTIVE") != "1"
}

func (s *session) confirmPlan(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, plan client.ChangePlan, guard protector) error {
	confirm, _ := cmd.Flags().GetString("confirm")
	if plan.Status.Irreversible || plan.Status.Risk == client.RiskDestructive || confirm != "" {
		if confirm == "" {
			return issue(errcode.CLI001, "confirmation", "")
		}
		name, err := s.confirmationTarget(ctx, api, plan, guard)
		if err != nil || name != confirm {
			return issue(errcode.CLI001, "confirmation", "")
		}
		return nil
	}
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return nil
	}
	if s.canConfirm() {
		confirmed, err := s.ConfirmChange(ctx, plan)
		if err == nil && confirmed {
			return nil
		}
	}
	return issue(errcode.CLI001, "required", "--yes")
}

func (s *session) confirmationTarget(ctx context.Context, api client.ClientInterface, plan client.ChangePlan, guard protector) (string, error) {
	if s.ResolveTargetName != nil {
		return s.ResolveTargetName(ctx, api, plan)
	}
	if plan.Spec.SubjectRef.Kind != "Operation" {
		return "", issue(errcode.CLI001, "confirmation", "")
	}
	response, err := api.GetOperation(ctx, plan.Spec.SubjectRef.Uid, &client.GetOperationParams{AcceptLanguage: &s.language})
	if err != nil {
		return "", executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return "", err
	}
	var operation client.Operation
	if json.Unmarshal(data, &operation) != nil || operation.Metadata.Uid != plan.Spec.SubjectRef.Uid || operation.Metadata.Name == "" {
		return "", issue(errcode.PLATFORM001, "response", "")
	}
	return operation.Metadata.Name, nil
}

func (s *session) addSecretFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("org-id", "", s.message("Organization ID", "조직 ID"))
	flags.String("purpose", "", s.message("Registered secret purpose", "등록된 시크릿 용도"))
	flags.Int("base-generation", -1, s.message("Expected resource generation", "기대 리소스 세대"))
}

func (s *session) secretRequest(cmd *cobra.Command, args []string, scopes map[string]string) (request, error) {
	if len(args) != 1 || !secretKey.MatchString(args[0]) {
		return request{}, issue(errcode.CLI001, "invalid", "KEY")
	}
	input, err := pathInputs(cmd, nil, []string{"org-id"}, scopes)
	if err != nil {
		return request{}, err
	}
	purpose, _ := cmd.Flags().GetString("purpose")
	base, _ := cmd.Flags().GetInt("base-generation")
	if !client.ScopedSecretValuePlanPurpose(purpose).Valid() {
		return request{}, issue(errcode.CLI001, "invalid", "--purpose")
	}
	if base < 0 {
		return request{}, issue(errcode.CLI001, "required", "--base-generation")
	}
	input.body, err = readStdin(cmd, 1<<16)
	if err == nil && !utf8.Valid(input.body) {
		clear(input.body)
		return request{}, issue(errcode.CLI001, "body", "--from-stdin")
	}
	if err != nil {
		return request{}, err
	}
	body := client.ScopedSecretValuePlan{
		Key: args[0], BaseGeneration: base, Purpose: client.ScopedSecretValuePlanPurpose(purpose),
	}
	body.ProjectRef = optionalID(scopes["project-id"])
	body.EnvironmentRef = optionalID(scopes["environment-id"])
	input.params, err = json.Marshal(body)
	return input, err
}

func optionalID(text string) *client.UID {
	if text == "" {
		return nil
	}
	id, _ := requiredID(text, "")
	return &id
}

func (s *session) setSecret(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, input request, guard protector) error {
	key, err := idempotencyKey(cmd)
	if err != nil {
		return err
	}
	value := string(input.body)
	body, err := decode[client.ScopedSecretValuePlan](input.params)
	if err != nil {
		return err
	}
	body.Value = &value
	guard = append(guard, value)
	params := &client.PlanSecretSetParams{IdempotencyKey: key, AcceptLanguage: &s.language}
	response, err := api.PlanSecretSet(ctx, input.ids[0], params, body)
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	return s.show(data, guard)
}
