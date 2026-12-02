package bootstrap

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"

	local "github.com/codename-dev/codename/internal/cp/local/bootstrap"
	"github.com/codename-dev/codename/internal/cp/rest"
)

type APIConfig struct {
	ManagementAddress string
	ManagementOrigin  string
	BootstrapSocket   string
	AccessProfile     string
	IsolationProfile  string
	TLSTermination    string
	TLS               *tls.Config
}

type APIDependencies = rest.Dependencies
type AccessState = rest.AccessState
type Authorization = rest.Authorization

type API struct {
	ManagementAddress string
	done              chan struct{}
	err               error
}

func (api *API) Wait() error {
	<-api.done
	return api.err
}

func StartAPI(ctx context.Context, config APIConfig, deps APIDependencies) (*API, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	if config.AccessProfile == "public" {
		if err := checkPublicReady(ctx, deps.ReadAccess); err != nil {
			return nil, err
		}
	}
	tcp, err := (&net.ListenConfig{}).Listen(ctx, "tcp", config.ManagementAddress)
	if err != nil {
		return nil, err
	}
	address := tcp.Addr().(*net.TCPAddr)
	routers, err := rest.New(ctx, rest.Config{
		ManagementOrigin: config.ManagementOrigin, AccessProfile: config.AccessProfile,
		IsolationProfile: config.IsolationProfile, TLSTermination: config.TLSTermination,
		ListenAddress: address.IP.String(), ListenPort: address.Port,
	}, deps)
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	socket, err := local.Listen(config.BootstrapSocket)
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	api := &API{ManagementAddress: address.String(), done: make(chan struct{})}
	go func() {
		defer close(api.done)
		defer func() {
			_ = tcp.Close()
			_ = socket.Close()
		}()
		api.err = routers.Serve(ctx, tcp, socket, config.TLS)
	}()
	return api, nil
}

func (config APIConfig) validate() error {
	host, _, err := net.SplitHostPort(config.ManagementAddress)
	addr, addrErr := netip.ParseAddr(host)
	if err != nil || addrErr != nil {
		return errors.New("management listen address requires a literal IP and port")
	}
	addr = addr.Unmap()
	if config.IsolationProfile != "standard" && config.IsolationProfile != "evaluation" {
		return errors.New("invalid isolation profile")
	}
	switch config.AccessProfile {
	case "local":
		if !addr.IsLoopback() {
			return errors.New("local management must listen on a loopback address")
		}
	case "lan":
		if !addr.IsPrivate() {
			return errors.New("LAN management must listen on a private address")
		}
	case "tailscale":
		if config.TLSTermination != "tailscale" {
			return errors.New("tailscale management requires Tailscale TLS termination")
		}
	case "public":
	default:
		return errors.New("invalid access profile")
	}
	return config.validateTLS(addr)
}

func (config APIConfig) validateTLS(addr netip.Addr) error {
	https := strings.HasPrefix(config.ManagementOrigin, "https://")
	switch config.TLSTermination {
	case "local":
		if config.TLS != nil && https {
			return nil
		}
		if config.TLS == nil && addr.IsLoopback() && config.AccessProfile == "local" && !https {
			return nil
		}
	case "edge", "tailscale":
		if config.TLS == nil && addr.IsLoopback() && https {
			return nil
		}
	}
	return errors.New("management requires TLS or a permitted loopback listener")
}

func checkPublicReady(ctx context.Context, read func(context.Context) (AccessState, error)) error {
	if read == nil {
		return errors.New("public management requires an access state source")
	}
	state, err := read(ctx)
	if err != nil {
		return err
	}
	if !state.Ready || !state.AdminMFAConfigured || !state.LoginRateLimitEnabled {
		return errors.New("public management requires completed onboarding, administrator MFA and login rate limiting")
	}
	return nil
}
