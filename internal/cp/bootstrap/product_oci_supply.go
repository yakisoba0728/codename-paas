package bootstrap

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/egress"
)

type productOCISupply struct{ keys attestation.OCIKeys }

func (c productConfig) configureOCISupply(cfg *WorkerConfig, services *productWorkerServices) error {
	keyFile := os.Getenv("CODENAME_OCI_TRUST_KEYS_FILE")
	endpoint := c.SupplyIntake
	if endpoint == nil {
		if keyFile == "" {
			return nil
		}
		if c.GitHub == nil {
			return errProductConfig
		}
		endpoint = &c.GitHub.Intake
	}
	if endpoint.Validate() != nil || (c.GitHub != nil && c.GitHub.Intake != *endpoint) {
		return errProductConfig
	}
	cfg.GitHubIntake = *endpoint
	services.oci = &productOCISupply{}
	if keyFile != "" {
		keys, err := readOCITrustKeys(keyFile)
		if err != nil {
			return err
		}
		services.oci.keys = keys
	}
	return nil
}

func (c productOCISupply) configure(deps *WorkerDependencies, store *postgres.Store, keys *workerSecretKeys, outbound ports.Egress) {
	if deps.Supply == nil {
		deps.Supply = &supply.Effects{}
	}
	effects := *deps.Supply
	effects.OCI = func(ctx context.Context, job ports.SupplyJob) (ports.OCIApproval, error) {
		proof, err := c.read(ctx, store, keys, outbound, job)
		switch {
		case err == nil:
			return proof, nil
		case ctx.Err() != nil:
			return ports.OCIApproval{}, ctx.Err()
		case errors.Is(err, registry.ErrReference), errors.Is(err, registry.ErrManifest), errors.Is(err, registry.ErrNotFound),
			errcode.Of(err) == errcode.WORK001, errcode.Of(err) == errcode.REQ006:
			return ports.OCIApproval{}, errcode.WORK001
		default:
			return ports.OCIApproval{}, errcode.RUN002
		}
	}
	deps.Supply = &effects
}

func (c productOCISupply) read(ctx context.Context, store *postgres.Store, keys *workerSecretKeys,
	outbound ports.Egress, job ports.SupplyJob) (ports.OCIApproval, error) {
	if c.keys == nil || job.Source.Git != nil || job.Source.Image == (work.Digest{}) {
		return ports.OCIApproval{}, errcode.WORK001
	}
	source := job.Source
	if source.PullCredential == (work.ID{}) {
		image, https := strings.CutPrefix(source.Repository, "https://")
		host, name, separated := strings.Cut(image, "/")
		if !https || !separated {
			return ports.OCIApproval{}, errcode.WORK001
		}
		client, err := registry.New("https://"+host, name, egress.Scoped(outbound, false))
		if err != nil {
			return ports.OCIApproval{}, err
		}
		return attestation.ReadApproval(ctx, client, job, secretvalue.Value{}, c.keys)
	}

	keyring := keys.current.Load()
	if keyring == nil {
		return ports.OCIApproval{}, errcode.RUN002
	}
	var proof ports.OCIApproval
	inspection := ports.RegistryInspection{Scope: job.Scope, Application: job.Application, Registry: source.Registry,
		PullVersion: source.PullCredential, ApplicationGeneration: job.ApplicationGeneration,
		RegistryGeneration: source.RegistryGeneration, TrustGeneration: job.Ref.TrustGeneration, Digest: source.Image}
	err := store.WithRegistryPullMaterial(ctx, job.Scope.InstallationID, inspection, func(material postgres.RegistryPullMaterial) error {
		return useRegistryPull(job.Scope, material, keyring, outbound, func(client *registry.Client, value secretvalue.Value) error {
			var err error
			proof, err = attestation.ReadApproval(ctx, client, job, value, c.keys)
			return err
		})
	})
	return proof, err
}
