package cli

import (
	"context"

	"github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/spf13/cobra"
)

func (s *session) releaseQuarantine(ctx context.Context, cmd *cobra.Command, api client.ClientInterface, input request, guard protector) error {
	incident, _ := cmd.Flags().GetString("incident-id")
	id, err := requiredID(incident, "--incident-id")
	if err != nil {
		return err
	}
	key, err := idempotencyKey(cmd)
	if err != nil {
		return err
	}
	proof, err := stepUpFromStdin(cmd)
	if err != nil {
		return err
	}
	if proof == "" {
		return issue(errcode.CLI001, "required", "--step-up-stdin")
	}
	guard = append(guard, proof)
	response, err := api.ReleaseAgentQuarantine(ctx, input.ids[0], input.ids[1],
		&client.ReleaseAgentQuarantineParams{IdempotencyKey: key, CodenameStepUp: proof, AcceptLanguage: &s.language},
		client.AgentQuarantineReleaseInput{IncidentId: id})
	if err != nil {
		return executionError(err)
	}
	data, err := readJSON(reply{response.StatusCode, response.Header.Get("Content-Type"), response.Body}, guard)
	if err != nil {
		return err
	}
	return s.show(data, guard)
}
