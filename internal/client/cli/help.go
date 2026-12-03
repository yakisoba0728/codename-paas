package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

const exampleID = "00000000-0000-4000-8000-000000000001"

func (s *session) commandHelp(cmd *cobra.Command, group []operation) {
	var description, examples []string
	for _, op := range group {
		if !op.exposed {
			continue
		}
		description = append(description, s.t("help.operation")+" "+op.ID)
		if op.ID == "startLogin" {
			examples = append(examples, "  "+cmd.CommandPath()+" --context team --ssh ops@server.example --from-stdin < login.json")
		}
		var follow []string
		for _, id := range op.Then {
			if slices.ContainsFunc(operations, func(candidate operation) bool { return candidate.ID == id && candidate.exposed }) {
				follow = append(follow, id)
			}
		}
		if len(follow) > 0 {
			description = append(description, s.t("help.follows")+" "+strings.Join(follow, ", "))
		}
		examples = append(examples, "  "+exampleCommand(cmd.CommandPath(), op)+"  # "+op.ID)
	}
	cmd.Long = strings.Join(description, "\n")
	cmd.Example = strings.Join(examples, "\n")
}

func exampleCommand(path string, op operation) string {
	_, variant, _ := strings.Cut(op.Command, " --")
	if variant != "" {
		path += " --" + variant + " --yes --join-key-file join.key --from-stdin < request.json"
	}
	for _, flag := range op.paths {
		path += " --" + flag + " " + exampleID
	}
	if slices.Contains(op.headers, "If-Match") {
		path += " --if-match '\"sha256:" + strings.Repeat("a", 64) + "\"'"
	}
	if slices.Contains(op.headers, "Codename-Step-Up") {
		path += " --step-up-file proof.txt"
	}
	switch op.ID {
	case "applyChangePlan":
		return path + " --plan-id " + exampleID + " --if-match '\"sha256:" + strings.Repeat("a", 64) + "\"' --yes"
	case "createToken":
		return path + " --kind ai --credential-file token.txt --from-stdin < request.json"
	case "startStepUp", "finishStepUp":
		return path + " --proof-file proof.txt --from-stdin < approval-proof.json"
	case "startLogin", "finishLogin", "reauthenticate":
		return path + " --context team --from-stdin < login.json"
	case "planSecretSet":
		return path + " MY_KEY --org-id " + exampleID + " --purpose runtime --base-generation 0 --from-stdin --dry-run < secret.txt"
	}
	if op.Flow == "plan-apply" {
		path += " --dry-run"
	}
	if op.body {
		path += " --from-stdin < request.json"
	}
	return path
}
