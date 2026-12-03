package bootstrap

import (
	"context"
	"crypto/tls"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

func (c productConfig) runAPI(ctx context.Context, dsn string) error {
	store, err := postgres.Open(ctx, dsn, postgres.API, 4)
	if err != nil {
		return err
	}
	defer store.Close()
	var config *tls.Config
	if c.TLSCertificate != "" || c.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(c.TLSCertificate, c.TLSKey)
		if err != nil {
			return errProductConfig
		}
		config = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	}
	api, err := StartAPI(ctx, APIConfig{
		ManagementAddress: c.Listen, ManagementOrigin: c.Origin, BootstrapSocket: c.BootstrapSocket,
		AccessProfile: c.AccessProfile, IsolationProfile: c.IsolationProfile, TLSTermination: "local", TLS: config,
	}, APIDependencies{
		ReadAccess: func(ctx context.Context) (AccessState, error) {
			ready, err := store.Bootstrapped(ctx, c.Installation)
			return AccessState{Ready: ready}, err
		},
		Authorize: func(context.Context, Authorization) (ports.Principal, error) {
			return ports.Principal{}, errcode.PLATFORM001
		},
	})
	if err != nil {
		return err
	}
	return api.Wait()
}
