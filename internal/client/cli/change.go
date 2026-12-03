package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	flags.String("plan-id", "", s.t("ui.required-plan-id"))
	flags.String("if-match", "", s.t("ui.strong-digest-of-the-reviewed-plan"))
	s.addConfirmationFlags(cmd)
}

func (s *session) addConfirmationFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("approval-ref", "", s.t("ui.approved-request-id"))
	flags.Bool("yes", false, s.t("ui.confirm-a-reviewed-change"))
	flags.String("confirm", "", s.t("ui.exact-name-of-the-reviewed-destructive-target"))
	flags.Bool("wait", true, s.t("ui.wait-for-the-operation"))
	flags.Bool("no-wait", false, s.t("ui.return-after-acceptance"))
	flags.Bool("step-up-stdin", false, s.t("ui.read-a-one-time-step-up-proof-from-stdin"))
	flags.String("step-up-file", "", s.t("ui.read-a-one-time-step-up-proof-from-a-private-file"))
	flags.Bool("totp-stdin", false, s.t("ui.read-totp-code-from-stdin"))
	flags.Duration("timeout", waitLimit, s.t("ui.maximum-wait-duration"))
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
	if !yes && confirm == "" && !s.promptEnabled() {
		return request{}, issue(errcode.CLI001, "required", "--yes / --confirm")
	}
	body, err := approvalInput(cmd)
	if err != nil {
		return request{}, err
	}
	input.body, err = json.Marshal(body)
	return input, err
}

func approvalInput(cmd *cobra.Command) (client.ApplyInput, error) {
	body := client.ApplyInput{}
	if approval, _ := cmd.Flags().GetString("approval-ref"); approval != "" {
		id, err := requiredID(approval, "--approval-ref")
		if err != nil {
			return client.ApplyInput{}, err
		}
		body.ApprovalRef = &id
	}
	return body, nil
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
	response, err := api.GetChangePlan(ctx, id, &client.GetChangePlanParams{AcceptLanguage: &s.language})
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	plan, err := reviewedPlan(data, link.Organization)
	if err != nil {
		return err
	}
	if plan.Metadata.Uid != id {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if match != planMatch(plan) {
		return issue(errcode.PLAN001, "", "")
	}
	s.printReview(plan, link)
	if err := s.confirmPlan(ctx, cmd, plan, guard); err != nil {
		return err
	}
	return s.submitApply(ctx, cmd, api, link, plan, key, body, guard, nil)
}

func aiCredential(guard protector) bool {
	return len(guard) > 0 && strings.HasPrefix(guard[0], "cdn_ai_")
}

func (s *session) completePlan(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, link Connection, data []byte, input request, guard protector) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if dryRun || aiCredential(guard) {
		return s.show(data, guard)
	}
	plan, err := reviewedPlan(data, link.Organization)
	if err != nil {
		return err
	}
	s.printReview(plan, link)
	if err := s.confirmPlan(ctx, cmd, plan, guard); err != nil {
		return err
	}
	body, err := approvalInput(cmd)
	if err != nil {
		return err
	}
	// A retry of a plan request uses the same key for its distinct apply request.
	key := sha256.Sum256([]byte("codename-cli-apply:" + input.planKey))
	var follow operationFollowUp
	if input.tailnet && waitsForApply(cmd) {
		claim, err := s.prepareTailnet(cmd, link, plan)
		if err != nil {
			return err
		}
		defer claim.output.close()
		follow = func(ctx context.Context, id client.UID, data []byte) error {
			claim.operation = id
			return s.claimTailnet(ctx, cmd, api, claim, data, guard)
		}
	}
	return s.submitApply(ctx, cmd, api, link, plan, hex.EncodeToString(key[:]), body, guard, follow)
}

func (s *session) printReview(plan client.ChangePlan, link Connection) {
	if s.output == "table" || s.canConfirm() {
		_, _ = fmt.Fprintln(s.Stderr, s.t("ui.review-plan"), plan.Metadata.Uid, plan.Status.Digest)
		_, _ = fmt.Fprintln(s.Stderr, s.t("review.origin"), link.Origin)
		_, _ = fmt.Fprintln(s.Stderr, s.t("review.org"), reviewScope(plan.Metadata.Org, link.Organization))
		_, _ = fmt.Fprintln(s.Stderr, s.t("review.project"), reviewScope(plan.Metadata.Project, link.Project))
		_, _ = fmt.Fprintln(s.Stderr, s.t("review.environment"), reviewScope(plan.Metadata.Environment, link.Environment))
		_, _ = fmt.Fprintln(s.Stderr, s.t("ui.plan-target"), cell(string(plan.Spec.SubjectRef.Kind)), plan.Spec.SubjectRef.Uid)
		if plan.Status.SubjectName != nil {
			_, _ = fmt.Fprintln(s.Stderr, s.t("review.name"), cell(*plan.Status.SubjectName))
		}
		for _, change := range plan.Status.Diff {
			_, _ = fmt.Fprintln(s.Stderr, cell(string(change.Change)), cell(change.Path))
		}
	}
}

func reviewScope(id *client.UID, fallback string) string {
	if id != nil {
		return id.String()
	}
	if fallback != "" {
		return fallback
	}
	return "–"
}

func waitsForApply(cmd *cobra.Command) bool {
	wait, _ := cmd.Flags().GetBool("wait")
	noWait, _ := cmd.Flags().GetBool("no-wait")
	return wait && !noWait
}

func (s *session) submitApply(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, link Connection, plan client.ChangePlan, key string, body client.ApplyInput, guard protector, follow operationFollowUp) error {
	params := &client.ApplyChangePlanParams{IfMatch: planMatch(plan), IdempotencyKey: key, AcceptLanguage: &s.language}
	proof, err := s.applyActionProof(ctx, cmd, api, plan, body, guard)
	if err != nil {
		return err
	}
	if proof != "" {
		params.CodenameStepUp = &proof
		guard = append(guard, proof)
	}
	response, err := api.ApplyChangePlan(ctx, plan.Metadata.Uid, params, body)
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	if !waitsForApply(cmd) {
		return s.show(data, guard)
	}
	var accepted client.Operation
	if json.Unmarshal(data, &accepted) != nil || !nonzeroID(accepted.Metadata.Uid) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return s.followAccepted(ctx, cmd, api, link, accepted.Metadata.Uid, guard, follow)
}

func applyProof(cmd *cobra.Command) (string, error) {
	if cmd.Flags().Changed("step-up-file") {
		if cmd.Flags().Changed("step-up-stdin") {
			return "", issue(errcode.CLI001, "invalid", "--step-up-file / --step-up-stdin")
		}
		return stepUpFromFile(cmd)
	}
	return stepUpFromStdin(cmd)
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

func reviewedPlan(data []byte, organization string) (client.ChangePlan, error) {
	var plan client.ChangePlan
	if json.Unmarshal(data, &plan) != nil || plan.Status == nil || !nonzeroID(plan.Metadata.Uid) ||
		!plan.Status.Risk.Valid() || !digestPattern.MatchString(planMatch(plan)) {
		return client.ChangePlan{}, issue(errcode.PLATFORM001, "response", "")
	}
	if plan.Metadata.Org != nil && disagrees(organization, plan.Metadata.Org.String()) {
		return client.ChangePlan{}, issue(errcode.CLI001, "conflict", "")
	}
	return plan, nil
}

func planMatch(plan client.ChangePlan) string { return `"` + string(plan.Status.Digest) + `"` }

func (s *session) canConfirm() bool {
	return s.CanPrompt && s.ConfirmChange != nil && !s.nonInteractive && s.Getenv("CODENAME_NONINTERACTIVE") != "1"
}

func (s *session) confirmPlan(ctx context.Context, cmd *cobra.Command, plan client.ChangePlan, guard protector) error {
	confirm, _ := cmd.Flags().GetString("confirm")
	if plan.Status.Irreversible || plan.Status.Risk == client.RiskDestructive || confirm != "" {
		return s.confirmName(cmd, plan.Status.SubjectName, guard)
	}
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return nil
	}
	if s.canConfirm() {
		confirmed, err := s.ConfirmChange(ctx)
		if err == nil && confirmed {
			return nil
		}
	}
	return issue(errcode.CLI001, "required", "--yes")
}

var reviewedName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func (s *session) confirmName(cmd *cobra.Command, name *string, guard protector) error {
	rejected := issue(errcode.CLI001, "confirmation", "")
	if name == nil || !reviewedName.MatchString(*name) || !guard.safeText(*name) {
		return rejected
	}
	confirm, _ := cmd.Flags().GetString("confirm")
	if !cmd.Flags().Changed("confirm") && s.promptEnabled() && s.ReadConfirmation != nil {
		prompt := fmt.Sprintf(s.message("Type %q to confirm the change", "변경을 확인하려면 %q을(를) 입력하세요"), *name)
		var err error
		confirm, err = s.ReadConfirmation(prompt)
		if err != nil {
			return rejected
		}
	}
	if confirm != *name {
		return rejected
	}
	return nil
}

func (s *session) addSecretFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("org-id", "", s.t("ui.organization-id"))
	flags.String("purpose", "", s.t("ui.registered-secret-purpose"))
	flags.Int("base-generation", -1, s.t("ui.expected-resource-generation"))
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

func (s *session) setSecret(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, link Connection, input request, guard protector) error {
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
	return s.completePlan(ctx, cmd, api, link, data, request{planKey: key}, guard)
}

func (s *session) promptEnabled() bool {
	return s.CanPrompt && !s.nonInteractive && s.Getenv("CODENAME_NONINTERACTIVE") != "1"
}
