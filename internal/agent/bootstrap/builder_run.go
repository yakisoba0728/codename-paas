package bootstrap

import (
	"context"
	"encoding/hex"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	"github.com/codename-dev/codename/internal/agent/secretfiles"
	buildagent "github.com/codename-dev/codename/internal/builder/agent"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/egress"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
	"github.com/codename-dev/codename/internal/workcodec"
)

func bindBuilderMaterial(s runtimeSessionConfig, cfg RuntimeConfig, components *RuntimeComponents, returned []byte) error {
	public, key, err := builderSealingKey(cfg.Builder, returned)
	if err != nil {
		return err
	}
	defer key.Destroy()
	node, err := secretfiles.NewNode(secretfiles.Identity{InstallationID: cfg.Installation, OrganizationID: s.Organization,
		AgentID: cfg.Target.AgentID, EnrollmentGeneration: work.Generation(s.EnrollmentGeneration)}, public, key)
	if err != nil {
		return errcode.AGENT001
	}
	vault := &buildMaterialVault{node: node, sets: make(map[buildMaterialScope]map[string]*heldBuildMaterial)}
	send := cfg.builderOutbound
	if send == nil {
		send = egress.Scoped(egress.New(), false)
	}
	effect := agentBuildEffect{github: githubread.New(send), host: components.builder, vault: vault, send: send}
	components.Executor = builderWork{build: effect.execute, admit: func(context.Context) error { return nil }, vault: vault}
	return nil
}

// builderSealingKey is the key that the CP seals build material to: the provisioned key
// until a return registers the next one (D-069).
func builderSealingKey(settings *BuilderRuntimeConfig, returned []byte) ([32]byte, secretvalue.Value, error) {
	if returned != nil {
		key, public, err := secretfiles.ScalarIdentity(returned)
		if err != nil {
			return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
		}
		return public, key, nil
	}
	public, err := hex.DecodeString(settings.SealingPublicKey)
	if err != nil || len(public) != 32 {
		return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
	}
	raw, err := config.ReadPrivate(settings.SealingKeyFile)
	if err != nil {
		return [32]byte{}, secretvalue.Value{}, errcode.AGENT001
	}
	defer clear(raw)
	return [32]byte(public), secretvalue.New(raw), nil
}

type buildOutbound = func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error)

type agentBuildEffect struct {
	send   buildOutbound
	github *githubread.Reader
	host   *buildkit.Builder
	vault  *buildMaterialVault
}

func (e agentBuildEffect) execute(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	action, ok := envelope.Action().(workcodec.BuildAction)
	if !ok {
		return runtime.Receipt{}, buildkit.ErrInput
	}
	values := e.vault.take(builderMaterialScope(envelope, action.Scope()))
	defer clearBuildMaterial(values)
	if source := values["source-token"]; source != nil {
		defer e.revokeSource(ctx, source.value)
	}
	source, report, err := approvedAgentBuild(action, envelope.Key(), values)
	if err != nil {
		return runtime.Receipt{}, err
	}
	if err := e.host.CheckAdmission(ctx); err != nil {
		return runtime.Receipt{}, err
	}
	digest, err := source.Run(ctx, e.github, e.host, e.send)
	if err != nil {
		return runtime.Receipt{}, err
	}
	report.Image, report.VerifiedAt = digest, time.Now().UTC()
	return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: action.Resource(), VerifiedBuild: &report}, nil
}

func (e agentBuildEffect) revokeSource(ctx context.Context, token secretvalue.Value) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := e.github.Revoke(ctx, token); err != nil {
		slog.Warn("could not revoke build source token")
	}
}

func approvedAgentBuild(action workcodec.BuildAction, key work.WorkKey,
	values map[string]*heldBuildMaterial) (buildagent.Build, work.VerifiedBuild, error) {
	input, scope := action.Input(), action.Scope()
	source, sourceErr := work.ParseID(input.GetSourceConnectionId())
	repository, repoErr := strconv.ParseInt(input.GetRepositoryId(), 10, 64)
	branch, branchOK := strings.CutPrefix(input.GetSourceRef(), "refs/heads/")
	pushVersion := input.GetDestination().GetCredentialVersionId()
	if sourceErr != nil || source == (work.ID{}) || repoErr != nil || repository <= 0 || !branchOK ||
		!input.GetVerifyGitMembership() || pushVersion == "" || input.GetDestination().GetRepository() == "" {
		return buildagent.Build{}, work.VerifiedBuild{}, buildkit.ErrInput
	}
	secrets, err := matchAgentBuildMaterials(action, values)
	if err != nil {
		return buildagent.Build{}, work.VerifiedBuild{}, err
	}
	args := make(map[string]string, len(input.BuildArgs))
	for _, arg := range input.BuildArgs {
		args[arg.GetKey()] = arg.GetValue()
	}
	return buildagent.Build{
		RepositoryID: repository, Branch: branch, Commit: input.GetSourceCommit(), Context: input.GetContextRelativePath(),
		Request: buildkit.Request{Trusted: true, Dockerfile: input.GetDockerfileRelativePath(), Target: input.GetStageTarget(),
			Arguments: args, Secrets: secrets, CacheScope: buildkit.CacheScope{Installation: key.InstallationID, Organization: key.OrganizationID,
				Project: scope.Project, Environment: scope.Environment, TrustGeneration: scope.Trust}},
		Repository: input.GetDestination().GetRepository(), SourceToken: values["source-token"].value, Push: values["registry-push"].value,
	}, work.VerifiedBuild{Source: source, Repository: input.GetRepositoryId(), Ref: input.GetSourceRef(), Commit: input.GetSourceCommit()}, nil
}

func matchAgentBuildMaterials(action workcodec.BuildAction, values map[string]*heldBuildMaterial) (map[string]secretvalue.Value, error) {
	input, now := action.Input(), time.Now()
	if len(values) != 2+len(input.Secrets) ||
		!matchBuildMaterial(values["source-token"], "source-key", "", now) ||
		!matchBuildMaterial(values["registry-push"], "registry-push", input.GetDestination().GetCredentialVersionId(), now) {
		return nil, errBuildMaterial
	}
	secrets := make(map[string]secretvalue.Value, len(input.Secrets))
	for _, ref := range input.Secrets {
		name, version := ref.GetKey(), ref.GetVersionId()
		if ref.GetPurpose() != "build" || version == "" || !workcodec.IsBuilderFileMaterial(ref) ||
			!matchBuildMaterial(values[name], "build", version, now) {
			return nil, errBuildMaterial
		}
		secrets[name] = values[name].value
	}
	return secrets, nil
}
