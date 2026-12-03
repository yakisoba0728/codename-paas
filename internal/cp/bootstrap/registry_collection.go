package bootstrap

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// RegistryGCAccount identifies a repository dedicated to its organization.
type RegistryGCAccount struct {
	Organization work.ID
	Registry     work.ID
}

func configureRegistryCollection(store *postgres.Store, account *RegistryGCAccount, gc *rollout.ImageGC,
	deleter *registry.Deleter) (func(context.Context) error, error) {
	if account == nil {
		return registryCollection(gc, deleter), nil
	}
	if deleter == nil || gc != nil {
		return nil, errcode.REQ006
	}
	collection, err := store.NewRegistryCollection(account.Organization, account.Registry, deleter.CollectionRepository())
	if err != nil {
		return nil, err
	}
	sink := collectionDeleter{account: *account, registry: *deleter, logger: slog.Default()}
	collector := rollout.ImageGC{Candidates: collection.Candidates, Store: collectionReferences{collection}, Registry: sink}
	return collector.Run, nil
}

type collectionReferences struct{ db postgres.RegistryCollection }

func (c collectionReferences) WithDigest(ctx context.Context, digest work.Digest, remove func(context.Context, rollout.ImageReferences) error) error {
	return c.db.WithDigest(ctx, digest, func(ctx context.Context) error {
		return remove(ctx, rollout.ImageReferences{})
	})
}

type collectionDeleter struct {
	account  RegistryGCAccount
	registry registry.Deleter
	logger   *slog.Logger
}

func (d collectionDeleter) Delete(ctx context.Context, digest work.Digest) error {
	err := d.registry.Delete(ctx, digest)
	var response *registry.DeleteResponseError
	if errors.As(err, &response) && response.Status >= 400 && response.Status < 500 && response.Status != http.StatusNotFound {
		d.logger.WarnContext(ctx, "레지스트리가 매니페스트 삭제를 거부해 수집 예약이 남았습니다",
			"organization", d.account.Organization.String(), "registry", d.account.Registry.String(),
			"digest", "sha256:"+digest.String(), "http_status", response.Status, "response", http.StatusText(response.Status))
	}
	return err
}
