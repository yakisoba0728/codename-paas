package bootstrap

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

func supplyEvaluator(fallback postgres.PlanEvaluator) postgres.PlanEvaluator {
	return func(ctx context.Context, tx ports.TenantTx, action model.Action, resource ports.ScopedResource, input json.RawMessage) (postgres.PlanEvaluation, error) {
		if ports.IsSupplyPlan(action) {
			return postgres.EvaluateSupplyPlan(ctx, tx, action, resource, input)
		}
		return fallback(ctx, tx, action, resource, input)
	}
}

func supplyDependencies(backing *postgres.PlanStore, config ReleaseDependencies) *rest.SupplyDependencies {
	inspect := config.InspectRegistry
	if inspect == nil {
		inspect = inspectPublicRegistry
	}
	return &rest.SupplyDependencies{Reader: backing, Installation: config.Installation, CursorKey: config.CursorKey,
		StageSecret: config.SecretStage,
		InspectArtifact: func(ctx context.Context, tx ports.TenantTx, app, registryID work.ID, digest work.Digest, base int64) ([]string, work.Generation, error) {
			if base < 1 {
				return nil, 0, errcode.REQ006
			}
			source, err := backing.ArtifactOrigin(ctx, tx, app, registryID, base)
			if err != nil {
				return nil, 0, err
			}
			var platforms []string
			if source.PullCredential != (work.ID{}) {
				if config.InspectPrivateRegistry == nil {
					return nil, 0, errcode.PLATFORM002
				}
				platforms, err = config.InspectPrivateRegistry(ctx, ports.RegistryInspection{
					Scope: source.Scope, Application: app, Registry: registryID, PullVersion: source.PullCredential,
					ApplicationGeneration: work.Generation(base), RegistryGeneration: source.Generation, TrustGeneration: source.TrustGeneration, Digest: digest,
				})
				err = registryInspectionError(err)
			} else {
				platforms, err = inspect(ctx, source, digest)
			}
			if errors.Is(err, errcode.RES001) {
				// A manifest the collector deleted is reported as in collection
				// until the claim is released.
				if reserved := backing.ArtifactCollectionReserved(ctx, tx, app, registryID, digest); reserved != nil {
					return nil, 0, reserved
				}
			}
			return platforms, source.Generation, err
		}}
}

func inspectPublicRegistry(ctx context.Context, source postgres.ArtifactRegistry, digest work.Digest) ([]string, error) {
	if source.PullCredential != (work.ID{}) {
		return nil, errcode.SECRET001
	}
	client, err := registry.New(source.Origin, source.Repository, egress.Scoped(egress.New(), false))
	if err != nil {
		return nil, errcode.REQ006
	}
	platforms, err := client.Platforms(ctx, digest, secretvalue.Value{})
	if errors.Is(err, registry.ErrNotFound) {
		return nil, errcode.RES001
	}
	if err != nil {
		return nil, errcode.RUN001
	}
	return platforms, nil
}

type supplySecretStore interface {
	StageSecretValue(context.Context, ports.TenantTx, ports.PlanRef, func(ports.SecretStageIntent) (ports.SealedSecretStage, error)) (ports.StagedValueRef, error)
	RecordRetiredSecretUse(context.Context, ports.TenantTx, ports.SecretPurpose) error
}

func supplySealer(store supplySecretStore, mac work.Digest, agreement *recipientAgreement) func(context.Context, ports.TenantTx, ports.PlanRef, ports.WriteOnlyValue) error {
	return func(ctx context.Context, tx ports.TenantTx, plan ports.PlanRef, value ports.WriteOnlyValue) error {
		key := secretvalue.New(mac[:])
		defer key.Destroy()
		_, err := store.StageSecretValue(ctx, tx, plan, func(intent ports.SecretStageIntent) (ports.SealedSecretStage, error) {
			keys, state, err := agreement.forPurpose(ctx, intent.Version.Purpose)
			if err != nil {
				return ports.SealedSecretStage{}, err
			}
			if state == recipientRetired {
				if err := store.RecordRetiredSecretUse(ctx, tx, intent.Version.Purpose); err != nil {
					return ports.SealedSecretStage{}, errcode.PLATFORM002
				}
			}
			return secrets.SealApprovedVersionStage(keys, key, intent, value)
		})
		return err
	}
}

func registryInspectionError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cpipc.ErrDenied):
		return errcode.SECRET001
	default:
		return errcode.PLATFORM002
	}
}
