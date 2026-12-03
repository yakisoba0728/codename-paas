package bootstrap

import (
	"bytes"
	"context"
	"slices"

	"github.com/codename-dev/codename/internal/adapters/github"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	domain "github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type productGitHubConfig struct {
	Organization, PrivateKeyVersion work.ID
	AppID, PrivateKeyFile           string
	Intake                          cpipc.Endpoint
	Verifier                        *cpipc.Endpoint
	WebhookSecrets                  []productWebhookSecret
}

type productWebhookSecret struct {
	Version work.ID
	File    string
}

func (c productGitHubConfig) configure(runtime *WorkerConfig, deps *WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys, signer cpipc.StepSigner) error {
	if c.Organization == (work.ID{}) || c.PrivateKeyVersion == (work.ID{}) || c.Intake.Validate() != nil ||
		(c.Verifier != nil && c.Verifier.Validate() != nil) {
		return errProductConfig
	}
	jwt, err := github.LoadAppToken(c.AppID, c.PrivateKeyFile)
	if err != nil {
		return errProductConfig
	}
	secretFiles := make(map[work.ID]string, len(c.WebhookSecrets))
	for _, secret := range c.WebhookSecrets {
		if secret.Version == (work.ID{}) || secretFiles[secret.Version] != "" || secret.File == "" {
			return errProductConfig
		}
		secretFiles[secret.Version] = secret.File
	}
	branches := func(ctx context.Context, source ports.SourceConnectionRef) ([]supply.GitHubBranch, error) {
		rows, err := store.WorkerGitHubBranches(ctx, c.Organization, c.PrivateKeyVersion, c.AppID, source)
		if err != nil {
			return nil, err
		}
		result := make([]supply.GitHubBranch, 0, len(rows))
		for _, row := range rows {
			result = append(result, supply.GitHubBranch{Organization: c.Organization,
				Hook: domain.GitHubHook{Source: row.Source, Ref: row.Ref, RepositoryID: row.Repository, InstallationID: row.Installation}})
		}
		return result, nil
	}
	deps.GitHubPolling = &GitHubPolling{
		Client: github.New(egress.Scoped(egress.New(), false)),
		Branches: func(ctx context.Context) ([]supply.GitHubBranch, error) {
			return branches(ctx, ports.SourceConnectionRef{})
		},
		AppJWT: func(ctx context.Context, branch supply.GitHubBranch) (secretvalue.Value, error) {
			approved, err := branches(ctx, branch.Hook.Source)
			if err != nil {
				return secretvalue.Value{}, err
			}
			if !slices.Contains(approved, branch) {
				return secretvalue.Value{}, errcode.RES002
			}
			return jwt()
		},
	}
	deps.GitHub = &supply.Webhooks{Secret: func(_ context.Context, org, version work.ID) (secretvalue.Value, error) {
		if org != c.Organization || secretFiles[version] == "" {
			return secretvalue.Value{}, errcode.RES001
		}
		return workerSecretFile(secretFiles[version])
	}}
	c.configureBuildIssuer(runtime, deps, store, keys, signer)
	runtime.GitHubIntake, runtime.WebhookVerifier = c.Intake, c.Verifier
	return nil
}

func (c productGitHubConfig) configureBuildIssuer(runtime *WorkerConfig, deps *WorkerDependencies, store *postgres.Store,
	keys *workerSecretKeys, signer cpipc.StepSigner) {
	effects := supply.Effects{}
	if deps.Supply != nil {
		effects = *deps.Supply
	}
	if effects.Build == nil {
		issuer := buildIssuer{store: store, signer: signer, holder: work.ID(runtime.Principal), keys: keys.current.Load, github: deps.GitHubPolling.Client,
			appJWT: func(ctx context.Context, job ports.SupplyJob) (secretvalue.Value, error) {
				git := job.Source.Git
				if git == nil || git.AppKey != c.PrivateKeyVersion || job.Ref.Organization != c.Organization {
					return secretvalue.Value{}, errcode.RUN002
				}
				return deps.GitHubPolling.AppJWT(ctx, supply.GitHubBranch{Organization: job.Ref.Organization, Hook: domain.GitHubHook{
					Source: git.Revision.Source, Ref: git.Revision.Ref, RepositoryID: git.Repository, InstallationID: git.Installation,
				}})
			}}
		effects.Build = issuer.build
	}
	deps.Supply = &effects
}

type productRegistryConfig struct {
	RegistryGCAccount
	Origin, Repository, CredentialFile string
}

func (c productRegistryConfig) configure(deps *WorkerDependencies) (secretvalue.Value, error) {
	client, err := registry.New(c.Origin, c.Repository, egress.Scoped(egress.New(), false))
	if err != nil {
		return secretvalue.Value{}, errProductConfig
	}
	credential, err := workerSecretFile(c.CredentialFile)
	if err != nil {
		return secretvalue.Value{}, errProductConfig
	}
	deps.RegistryGCAccount = &c.RegistryGCAccount
	deps.RegistryDeleter = &registry.Deleter{Client: client, Credential: credential}
	return credential, nil
}

func workerSecretFile(path string) (secretvalue.Value, error) {
	raw, err := config.ReadPrivate(path)
	if err != nil {
		return secretvalue.Value{}, errProductConfig
	}
	defer clear(raw)
	value := bytes.TrimSpace(raw)
	if len(value) == 0 || len(value) > 4096 {
		return secretvalue.Value{}, errProductConfig
	}
	return secretvalue.New(value), nil
}
