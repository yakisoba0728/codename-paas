package bootstrap

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/cp/worker/supply"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func (env apiEnvironment) openStores(ctx context.Context, dsn string) (management, webhook *postgres.Store, verifier postgres.GitHubIngressVerifier, err error) {
	management, err = postgres.Open(ctx, dsn, postgres.API, 8)
	if err != nil || env.webhookAddress == "" {
		return management, nil, nil, err
	}
	check, err := cpipc.NewWebhookVerifier(cpipc.Endpoint{Path: env.webhookVerifySocket, PeerUID: env.webhookUID})
	if err != nil {
		management.Close()
		return nil, nil, nil, err
	}
	webhook, err = postgres.Open(ctx, dsn, postgres.API, 2)
	if err != nil {
		management.Close()
		return nil, nil, nil, err
	}
	return management, webhook, postgres.GitHubIngressVerifier(check), nil
}

func runWithWebhookVerifier(ctx context.Context, endpoint *cpipc.Endpoint, hooks *supply.Webhooks, run func(context.Context) error) error {
	if endpoint == nil {
		return run(ctx)
	}
	if hooks == nil || hooks.Secret == nil {
		return cpipc.ErrConfig
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server, err := cpipc.StartWebhookVerifier(ctx, *endpoint, cpipc.WebhookVerifier(hooks.VerifyIngress))
	if err != nil {
		return err
	}
	closed := make(chan error, 1)
	go func() {
		closed <- server.Wait()
		cancel()
	}()
	err = run(ctx)
	cancel()
	return errors.Join(err, <-closed)
}

func (r ReleaseDependencies) configureWebhook(config APIConfig, deps *APIDependencies) error {
	if config.WebhookAddress == "" {
		return nil
	}
	if r.WebhookStore == nil || r.WebhookStore == r.Store || r.WebhookVerify == nil {
		return cpipc.ErrConfig
	}
	deps.ReceiveWebhook = func(ctx context.Context, delivery ports.GitHubDelivery) (bool, error) {
		return r.WebhookStore.ReceiveGitHub(ctx, r.Installation, delivery, r.WebhookVerify)
	}
	return nil
}
