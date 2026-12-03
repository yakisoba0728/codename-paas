package cli

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/platform/work"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

var issuedTokenPattern = regexp.MustCompile(`^cdn_(pat|ci|ai|et|cf)_[A-Za-z0-9_-]{43}$`)

func (s *session) actionProof(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, data []byte, guard protector) error {
	var input struct {
		Intent client.StepUpIntent `json:"intent"`
		TOTP   string              `json:"totp"`
	}
	if json.Unmarshal(data, &input) != nil || input.Intent.Operation == "" || input.TOTP == "" {
		return issue(errcode.CLI001, "body", "--from-stdin")
	}
	output, err := newSecretOutput(cmd, "proof-file")
	if err != nil {
		return err
	}
	defer output.close()
	guard = append(guard, input.TOTP)
	issued, err := s.issueProof(ctx, api, input.Intent, input.TOTP, guard)
	if err != nil {
		return err
	}
	if !stepUpPattern.MatchString(issued.Proof) || issued.ExpiresAt.IsZero() {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if err := output.write(issued.Proof); err != nil {
		return err
	}
	return s.writeValue(map[string]any{"expiresAt": issued.ExpiresAt}, append(guard, issued.Proof))
}

func (s *session) issueProof(ctx context.Context, api client.ClientInterface, intent client.StepUpIntent, totp string, guard protector) (client.StepUpProofIssued, error) {
	response, err := api.StartStepUp(ctx, &client.StartStepUpParams{AcceptLanguage: &s.language}, intent)
	if err != nil {
		return client.StepUpProofIssued{}, executionError(err)
	}
	challenge, err := credentialResponse[client.StepUpChallenge](reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return client.StepUpProofIssued{}, err
	}
	if !nonzeroID(challenge.ChallengeId) {
		return client.StepUpProofIssued{}, issue(errcode.PLATFORM001, "response", "")
	}
	response, err = api.FinishStepUp(ctx, &client.FinishStepUpParams{AcceptLanguage: &s.language},
		client.StepUpProofInput{ChallengeId: challenge.ChallengeId, Totp: &totp})
	if err != nil {
		return client.StepUpProofIssued{}, executionError(err)
	}
	return credentialResponse[client.StepUpProofIssued](reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
}

func (s *session) createToken(ctx context.Context, cmd *cobra.Command, op operation, api client.ClientInterface, input request, guard protector) error {
	output, err := newSecretOutput(cmd, "credential-file")
	if err != nil {
		return err
	}
	defer output.close()
	response, err := op.call(ctx, api, input)
	if err != nil {
		return executionError(err)
	}
	guard = append(guard, input.stepUp)
	issued, err := credentialResponse[client.TokenIssued](response, guard)
	if err != nil {
		return err
	}
	if !issuedTokenPattern.MatchString(issued.Token) || !nonzeroID(issued.Metadata.Uid) {
		return issue(errcode.PLATFORM001, "response", "")
	}
	if err := output.write(issued.Token); err != nil {
		return err
	}
	fields := map[string]any{"metadata": issued.Metadata, "publicExposure": issued.PublicExposure}
	if issued.EnrollmentURL != nil {
		fields["enrollmentURL"] = issued.EnrollmentURL
		fields["caFingerprint"] = issued.CaFingerprint
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return issue(errcode.PLATFORM001, "response", "")
	}
	return s.show(encoded, append(guard, issued.Token))
}

func tokenInput(cmd *cobra.Command) ([]byte, error) {
	flags := cmd.Flags()
	kind, _ := flags.GetString("kind")
	if flags.Changed("target-kind") || flags.Changed("target-id") || flags.Changed("roles") || flags.Changed("ttl") {
		if kind != "enrollment" || flags.Changed("request-file") || flags.Changed("from-stdin") {
			return nil, issue(errcode.CLI001, "arguments", "")
		}
		return enrollmentTokenInput(cmd)
	}
	data, err := mutationBody(cmd)
	if err != nil {
		return nil, err
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(data, &body) != nil || body == nil {
		return nil, issue(errcode.CLI001, "body", "--from-stdin")
	}
	if kind == "" {
		return data, nil
	}
	if !slices.Contains([]string{"pat", "ci", "ai", "confirmation", "enrollment"}, kind) {
		return nil, issue(errcode.CLI001, "invalid", "--kind")
	}
	encoded, _ := json.Marshal(kind)
	if supplied := body["kind"]; supplied != nil && string(supplied) != string(encoded) {
		return nil, issue(errcode.CLI001, "invalid", "--kind")
	}
	body["kind"] = encoded
	return json.Marshal(body)
}

func enrollmentTokenInput(cmd *cobra.Command) ([]byte, error) {
	flags := cmd.Flags()
	kind, _ := flags.GetString("target-kind")
	target, _ := flags.GetString("target-id")
	roles, _ := flags.GetStringSlice("roles")
	ttl, _ := flags.GetDuration("ttl")
	id, err := work.ParseID(target)
	if err != nil || id == (work.ID{}) {
		return nil, issue(errcode.CLI001, "invalid", "--target-id")
	}
	if kind != "Server" && kind != "Cluster" {
		return nil, issue(errcode.CLI001, "invalid", "--target-kind")
	}
	input := client.EnrollmentTokenInput{Kind: "enrollment", TargetRef: client.TargetRef{Uid: client.UID(id), Kind: client.TargetRefKind(kind)}}
	for _, role := range roles {
		if !slices.Contains([]string{"workload", "edge", "builder", "cluster-connector"}, role) {
			return nil, issue(errcode.CLI001, "invalid", "--roles")
		}
		input.Roles = append(input.Roles, client.AgentRole(role))
	}
	if len(input.Roles) < 1 || len(input.Roles) > 4 {
		return nil, issue(errcode.CLI001, "invalid", "--roles")
	}
	if flags.Changed("ttl") {
		if ttl < time.Minute || ttl > 10*time.Minute || ttl%time.Second != 0 {
			return nil, issue(errcode.CLI001, "invalid", "--ttl")
		}
		input.TtlSeconds = new(int(ttl / time.Second))
	}
	return json.Marshal(input)
}
