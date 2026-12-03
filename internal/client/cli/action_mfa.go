package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/spf13/cobra"
)

func automaticMFA(operation string) bool {
	switch operation {
	case "approveApproval", "denyApproval", "createToken", "revokeToken":
		return true
	default:
		return false
	}
}

func emptyHumanBody(operation string) bool {
	return automaticMFA(operation) && operation != "createToken"
}

func (s *session) fillMutationProof(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, op operation, input *request, guard protector) error {
	if !automaticMFA(op.ID) || input.stepUp != "" {
		return nil
	}
	intent, err := s.mutationIntent(ctx, cmd, api, op, input, guard)
	if err != nil {
		return err
	}
	proof, err := s.proveAction(ctx, cmd, api, intent, guard)
	if err != nil {
		return err
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(input.params, &params) != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	input.stepUp = proof
	params["Codename-Step-Up"], _ = json.Marshal(proof)
	input.params, err = json.Marshal(params)
	return err
}

func (s *session) mutationIntent(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, op operation, input *request, guard protector) (client.StepUpIntent, error) {
	intent := client.StepUpIntent{Operation: client.StepUpIntentOperation(op.ID), OrgRef: &input.ids[0]}
	switch op.ID {
	case "approveApproval", "denyApproval":
		return s.approvalIntent(ctx, cmd, api, intent, input.ids[1], guard)
	case "createToken":
		body, err := tokenInput(cmd, input.body)
		if err != nil {
			return intent, err
		}
		var refs struct {
			ProjectRef, EnvironmentRef *client.UID
		}
		if json.Unmarshal(body, &refs) != nil {
			return intent, issue(errcode.CLI001, "body", "--request-file")
		}
		intent.ProjectRef, intent.EnvironmentRef = refs.ProjectRef, refs.EnvironmentRef
		return bodyIntent(intent, body)
	default:
		intent.TargetRef = &input.ids[1]
		return bodyIntent(intent, input.body)
	}
}

func (s *session) approvalIntent(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, intent client.StepUpIntent, id client.UID, guard protector) (client.StepUpIntent, error) {
	response, err := api.GetApproval(ctx, *intent.OrgRef, id, &client.GetApprovalParams{AcceptLanguage: &s.language})
	if err != nil {
		return intent, executionError(err)
	}
	approval, err := credentialResponse[client.Approval](reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return intent, err
	}
	if approval.Metadata.Uid != id {
		return intent, issue(errcode.PLATFORM001, "response", "")
	}
	match, _ := cmd.Flags().GetString("if-match")
	intent.ProjectRef, intent.EnvironmentRef = approval.Metadata.Project, approval.Metadata.Environment
	intent.TargetRef, intent.RequestDigest = &id, new(strings.Trim(match, "\""))
	return intent, nil
}

func bodyIntent(intent client.StepUpIntent, body []byte) (client.StepUpIntent, error) {
	digest, err := requestproof.Digest(body)
	if err == nil {
		intent.RequestDigest = new("sha256:" + digest.String())
	}
	return intent, err
}

var totpPattern = regexp.MustCompile(`^[0-9]{6}$`)

func (s *session) proveAction(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, intent client.StepUpIntent, guard protector) (string, error) {
	totp, err := s.actionTOTP(ctx, cmd)
	if err != nil {
		return "", err
	}
	issued, err := s.issueProof(ctx, api, intent, totp, append(guard, totp))
	if err != nil {
		return "", err
	}
	if !stepUpPattern.MatchString(issued.Proof) {
		return "", issue(errcode.PLATFORM001, "response", "")
	}
	return issued.Proof, nil
}

func (s *session) actionTOTP(ctx context.Context, cmd *cobra.Command) (string, error) {
	var code string
	var err error
	fromStdin, _ := cmd.Flags().GetBool("totp-stdin")
	if fromStdin {
		data, readErr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 9))
		defer clear(data)
		code, err = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), readErr
	} else if s.ReadTOTP != nil && !s.nonInteractive && s.Getenv("CODENAME_NONINTERACTIVE") != "1" {
		code, err = s.ReadTOTP(ctx)
	}
	if err != nil || !totpPattern.MatchString(code) {
		return "", issue(errcode.AUTH003, "mfa", "")
	}
	return code, nil
}

func mutationBody(cmd *cobra.Command) ([]byte, error) {
	path, _ := cmd.Flags().GetString("request-file")
	if path == "" {
		if code, _ := cmd.Flags().GetBool("totp-stdin"); code {
			return nil, issue(errcode.CLI001, "required", "--request-file")
		}
		return readStdin(cmd, 1<<20)
	}
	if fromStdin, _ := cmd.Flags().GetBool("from-stdin"); fromStdin {
		return nil, issue(errcode.CLI001, "arguments", "")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, issue(errcode.CLI001, "body", "--request-file")
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, issue(errcode.CLI001, "body", "--request-file")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || len(bytes.TrimSpace(data)) == 0 {
		clear(data)
		return nil, issue(errcode.CLI001, "body", "--request-file")
	}
	return data, nil
}

func (s *session) invokeWithProof(ctx context.Context, cmd *cobra.Command, op operation, api client.ClientInterface, link Connection, input request, guard protector) error {
	if err := s.fillMutationProof(ctx, cmd, api, op, &input, guard); err != nil {
		return err
	}
	defer clear(input.params)
	return s.invoke(ctx, cmd, op, api, link, input, guard)
}

func (s *session) applyActionProof(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, plan client.ChangePlan, body client.ApplyInput, guard protector) (string, error) {
	needsStepUp := slices.ContainsFunc(plan.Status.Conditions, func(condition client.Condition) bool {
		return condition.Type == "ApplyStepUpRequired" && condition.Status == "True"
	})
	explicitProof := cmd.Flags().Changed("step-up-file") || cmd.Flags().Changed("step-up-stdin")
	fromStdin, _ := cmd.Flags().GetBool("totp-stdin")
	if !fromStdin && (explicitProof || !needsStepUp && (!plan.Status.Irreversible || !s.canConfirm())) {
		return applyProof(cmd)
	}
	if explicitProof {
		return "", issue(errcode.CLI001, "arguments", "")
	}
	var approval string
	if body.ApprovalRef != nil {
		approval = body.ApprovalRef.String()
	}
	digest, err := requestproof.ApplyDigest(plan.Status.Digest, approval)
	if err != nil {
		return "", err
	}
	return s.proveAction(ctx, cmd, api, client.StepUpIntent{
		Operation: "applyChangePlan", RequestDigest: new("sha256:" + digest.String()), TargetRef: &plan.Spec.SubjectRef.Uid,
		OrgRef: plan.Metadata.Org, ProjectRef: plan.Metadata.Project, EnvironmentRef: plan.Metadata.Environment,
	}, guard)
}
