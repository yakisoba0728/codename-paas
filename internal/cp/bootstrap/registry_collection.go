package bootstrap

import (
	"context"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/registry"
	"github.com/codename-dev/codename/internal/cp/worker/rollout"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

// RegistryGCAccount identifies an exclusively managed repository in PostgreSQL.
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
	collector := rollout.ImageGC{Candidates: collection.Candidates, Store: collectionReferences{collection}, Registry: *deleter}
	return collector.Run, nil
}

type collectionReferences struct{ db postgres.RegistryCollection }

func (c collectionReferences) WithDigest(ctx context.Context, digest work.Digest, remove func(context.Context, rollout.ImageReferences) error) error {
	return c.db.WithDigest(ctx, digest, func(ctx context.Context) error {
		return remove(ctx, rollout.ImageReferences{})
	})
}
