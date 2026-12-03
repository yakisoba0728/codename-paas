package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

type tailnetClaim struct {
	org, server, operation client.UID
	output                 *secretOutput
}

var (
	joinTOTP = regexp.MustCompile(`^[0-9]{6}$`)
	joinKey  = regexp.MustCompile(`^tskey-[A-Za-z0-9_-]+$`)
)

func (s *session) addTailnetFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("join-key-file", "", s.t("join.key-file"))
	flags.String("join-totp-file", "", s.t("join.totp-file"))
	flags.String("join-operation", "", s.t("join.operation"))
	flags.String("server-id", "", s.t("join.server"))
}

func tailnetResumeInput(cmd *cobra.Command, args []string, scopes map[string]string) (request, error) {
	network, _ := cmd.Flags().GetString("network")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if network != "tailscale" || len(args) != 0 || dryRun || cmd.Flags().Changed("from-stdin") {
		return request{}, issue(errcode.CLI001, "invalid", "--join-operation / --network tailscale")
	}
	input, err := pathInputs(cmd, nil, []string{"org-id", "server-id", "join-operation"}, scopes)
	if err != nil {
		return request{}, err
	}
	input.join = &tailnetClaim{org: input.ids[0], server: input.ids[1], operation: input.ids[2]}
	return input, nil
}

func (s *session) prepareTailnet(cmd *cobra.Command, link Connection, plan client.ChangePlan) (tailnetClaim, error) {
	if plan.Spec.SubjectRef.Kind != "Server" || !nonzeroID(plan.Spec.SubjectRef.Uid) {
		return tailnetClaim{}, issue(errcode.PLATFORM001, "response", "")
	}
	org, err := requiredID(link.Organization, "--org-id")
	if err != nil {
		return tailnetClaim{}, err
	}
	claim := tailnetClaim{org: org, server: plan.Spec.SubjectRef.Uid}
	claim.output, err = s.tailnetOutput(cmd)
	return claim, err
}

func (s *session) tailnetOutput(cmd *cobra.Command) (*secretOutput, error) {
	file, _ := cmd.Flags().GetString("join-totp-file")
	if file == "" && (s.nonInteractive || s.Getenv("CODENAME_NONINTERACTIVE") == "1" || s.ReadJoinTOTP == nil) {
		return nil, issue(errcode.CLI001, "required", "--join-totp-file")
	}
	return newSecretOutput(cmd, "join-key-file")
}

func (s *session) resumeTailnet(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, claim tailnetClaim, guard protector) error {
	data, complete, err := s.operationState(ctx, api, claim.operation, guard)
	if err != nil {
		return err
	}
	if !complete {
		return operationError(issue(errcode.CLI002, "join.pending", ""), claim.operation)
	}
	claim.output, err = s.tailnetOutput(cmd)
	if err != nil {
		return err
	}
	defer claim.output.close()
	if err := s.claimTailnet(ctx, cmd, api, claim, data, guard); err != nil {
		return operationError(err, claim.operation)
	}
	return s.show(data, guard)
}

func (s *session) claimTailnet(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, claim tailnetClaim, data []byte, guard protector) error {
	var operation client.Operation
	if json.Unmarshal(data, &operation) != nil || operation.Spec.Type != "planServerAdd" ||
		operation.Spec.SubjectRef.Kind != "Server" || operation.Spec.SubjectRef.Uid != claim.server ||
		operation.Metadata.Org != nil && *operation.Metadata.Org != claim.org {
		return issue(errcode.CLI001, "invalid", "--join-operation")
	}
	totp, err := s.tailnetTOTP(ctx, cmd)
	if err != nil {
		return err
	}
	// The step-up intent uses the wire digest of this registration operation.
	digest := sha256.Sum256(append([]byte("codename/tailnet-join-claim/v1/"), claim.operation[:]...))
	intent := client.StepUpIntent{Operation: client.IssueTailnetJoin, OrgRef: &claim.org, TargetRef: &claim.server,
		RequestDigest: new(client.Digest("sha256:" + hex.EncodeToString(digest[:])))}
	proof, err := s.issueProof(ctx, api, intent, totp, append(guard, totp))
	if err != nil {
		return err
	}
	if !stepUpPattern.MatchString(proof.Proof) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return s.receiveJoinKey(ctx, api, claim, proof.Proof, append(guard, totp, proof.Proof))
}

func (s *session) tailnetTOTP(ctx context.Context, cmd *cobra.Command) (string, error) {
	var code string
	var err error
	if cmd.Flags().Changed("join-totp-file") {
		code, err = privateInput(cmd, "join-totp-file", 8)
	} else {
		code, err = s.ReadJoinTOTP(ctx)
	}
	if err != nil || !joinTOTP.MatchString(code) {
		return "", issue(errcode.AUTH003, "mfa", "")
	}
	return code, nil
}

func (s *session) receiveJoinKey(ctx context.Context, api client.ClientInterface, claim tailnetClaim, proof string, guard protector) error {
	key := sha256.Sum256(append([]byte("codename-cli-tailnet-join:"), claim.operation[:]...))
	params := &client.IssueTailnetJoinParams{IdempotencyKey: hex.EncodeToString(key[:]), CodenameStepUp: proof, AcceptLanguage: &s.language}
	response, err := api.IssueTailnetJoin(ctx, claim.org, claim.server, params, client.JoinClaim{OperationRef: claim.operation})
	if err != nil {
		return executionError(err)
	}
	issued, err := credentialResponse[client.JoinMaterialIssued](reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	if len(issued.AuthKey) > 1024 || !joinKey.MatchString(issued.AuthKey) || issued.ExpiresAt.IsZero() {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return claim.output.write(issued.AuthKey)
}

func (s *session) preflightTailnet(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, input request, guard protector) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	if input.join == nil && (!input.tailnet || dryRun || aiCredential(guard)) {
		return nil
	}
	if input.join == nil && !waitsForApply(cmd) && (cmd.Flags().Changed("join-key-file") || cmd.Flags().Changed("join-totp-file")) {
		return issue(errcode.CLI001, "join.no-wait", "--no-wait")
	}
	response, err := api.GetAccess(ctx, &client.GetAccessParams{AcceptLanguage: &s.language})
	if err != nil {
		return executionError(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == 404 {
		return issue(errcode.CLI001, "join.unavailable", "")
	}
	if response.StatusCode != 200 {
		return readProblem(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	}
	if response.Header.Get("Codename-Tailnet-Join") != "1" {
		return issue(errcode.CLI001, "join.unavailable", "")
	}
	return nil
}
