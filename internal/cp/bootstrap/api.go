package bootstrap

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	local "github.com/codename-dev/codename/internal/cp/local/bootstrap"
	upgrade "github.com/codename-dev/codename/internal/cp/local/upgrade"
	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/lifecycle"
	"github.com/codename-dev/codename/internal/platform/log"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type ProviderMaterialSocket struct {
	Path      string
	WorkerUID uint32
	Intake    ports.ProviderMaterialIntake
}

type APIConfig struct {
	ManagementAddress string
	ManagementOrigin  string
	BootstrapSocket   string
	AccessProfile     string
	IsolationProfile  string
	TLSTermination    string
	TLS               *tls.Config
	ProviderMaterial  *ProviderMaterialSocket
	WebhookAddress    string
	WebhookTLS        *tls.Config
}

type APIDependencies = rest.Dependencies
type AccessState = rest.AccessState
type Authorization = rest.Authorization
type OperationView = rest.OperationView

func IdentityDependencies(service *identity.Service, backend *postgres.IdentityStore, operator model.InstallAction,
	readAccess func(context.Context) (AccessState, error)) APIDependencies {
	return rest.IdentityDependencies(service, rest.IdentityBackend(backend), operator, readAccess)
}

type API struct {
	*lifecycle.Task
	ManagementAddress string
	WebhookAddress    string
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
		ListenAddress: address.IP.String(), ListenPort: address.Port, WebhookListener: config.WebhookAddress != "",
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
	var hooks net.Listener
	if config.WebhookAddress != "" {
		if deps.ReceiveWebhook == nil {
			_ = tcp.Close()
			_ = socket.Close()
			return nil, errors.New("public webhook listener requires an API receipt store")
		}
		hooks, err = (&net.ListenConfig{}).Listen(ctx, "tcp", config.WebhookAddress)
		if err != nil {
			_ = tcp.Close()
			_ = socket.Close()
			return nil, err
		}
	}
	run, cancel := context.WithCancel(ctx)
	material, err := config.providerMaterial(run)
	if err != nil {
		cancel()
		_ = tcp.Close()
		_ = socket.Close()
		if hooks != nil {
			_ = hooks.Close()
		}
		return nil, err
	}
	api := &API{ManagementAddress: address.String()}
	if hooks != nil {
		api.WebhookAddress = hooks.Addr().String()
	}
	api.Task = lifecycle.Start(func() error {
		defer func() {
			_ = tcp.Close()
			_ = socket.Close()
		}()
		if hooks != nil {
			defer func() { _ = hooks.Close() }()
		}
		serve := func(ctx context.Context) error {
			return routers.ServeWithWebhook(ctx, tcp, socket, hooks, config.TLS, config.WebhookTLS)
		}
		return serveAPI(run, cancel, serve, material)
	})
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
	if config.WebhookAddress != "" {
		address, err := netip.ParseAddrPort(config.WebhookAddress)
		if err != nil || config.AccessProfile != "public" || config.ManagementAddress == config.WebhookAddress ||
			(config.WebhookTLS == nil && !address.Addr().Unmap().IsLoopback()) {
			return errors.New("webhook listener requires a separate public HTTPS entry or loopback behind TLS")
		}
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

var errAPIConfiguration = errors.New("api configuration is missing or invalid")

type apiEnvironment struct {
	installation                  work.ID
	databaseFile, identityFile    string
	address, socket, termination  string
	certificate, privateKey       string
	webhookAddress, webhookSocket string
	webhookVerifySocket           string
	webhookUID                    uint32
	supplyIntake                  *SupplyIntakeConfig
}

func readAPIEnvironment() (apiEnvironment, error) {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	env := apiEnvironment{
		installation: installation, databaseFile: os.Getenv("CODENAME_DATABASE_DSN_FILE"),
		identityFile: os.Getenv("CODENAME_IDENTITY_KEY_FILE"), address: os.Getenv("CODENAME_MANAGEMENT_ADDRESS"),
		socket: os.Getenv("CODENAME_BOOTSTRAP_SOCKET"), termination: os.Getenv("CODENAME_MANAGEMENT_TLS_TERMINATION"),
		certificate: os.Getenv("CODENAME_MANAGEMENT_CERT_FILE"), privateKey: os.Getenv("CODENAME_MANAGEMENT_KEY_FILE"),
		webhookAddress: os.Getenv("CODENAME_WEBHOOK_ADDRESS"), webhookSocket: os.Getenv("CODENAME_GITHUB_INTAKE_SOCKET"),
		webhookVerifySocket: os.Getenv("CODENAME_GITHUB_VERIFY_SOCKET"),
	}
	if env.termination == "" {
		env.termination = "local"
	}
	if err != nil || env.databaseFile == "" || env.identityFile == "" || env.address == "" || env.socket == "" {
		return env, errAPIConfiguration
	}
	workerUID := os.Getenv("CODENAME_GITHUB_WORKER_UID")
	if err := env.verifyWebhookEnvironment(workerUID); err != nil {
		return env, err
	}
	env.supplyIntake, err = configuredSupplyIntake(os.Getenv("CODENAME_SUPPLY_INTAKE"), os.Getenv("CODENAME_OCI_TRUST_KEYS_FILE"))
	return env, err
}

func (env *apiEnvironment) verifyWebhookEnvironment(workerUID string) error {
	if env.webhookAddress == "" && env.webhookSocket == "" && workerUID == "" && env.webhookVerifySocket == "" {
		return nil
	}
	uid, err := strconv.ParseUint(workerUID, 10, 32)
	if err != nil || uid == 0 || env.webhookSocket == "" ||
		(env.webhookAddress != "" && (env.webhookVerifySocket == "" || env.webhookVerifySocket == env.webhookSocket)) {
		return errAPIConfiguration
	}
	env.webhookUID = uint32(uid)
	return nil
}

func runAPI(ctx context.Context, output io.Writer) int {
	env, err := readAPIEnvironment()
	if err != nil {
		_, _ = fmt.Fprintln(output, err)
		return 2
	}
	if err := env.serve(ctx, output); err != nil {
		if errors.Is(err, errSecretKeyPermissions) {
			_, _ = fmt.Fprintln(output, "api secret key file ownership or mode is invalid")
		} else {
			_, _ = fmt.Fprintln(output, "api startup or serving failed")
		}
		return 1
	}
	return 0
}

func (env apiEnvironment) serve(ctx context.Context, output io.Writer) error {
	agreement, privateRegistry, err := configuredRecipientAgreement()
	if err != nil {
		return err
	}
	database, err := readAPISecret(env.databaseFile, 4096)
	if err != nil {
		return err
	}
	store, webhookStore, webhookVerify, err := env.openStores(ctx, strings.TrimSpace(string(database)))
	clear(database)
	if err != nil {
		return err
	}
	defer store.Close()
	if webhookStore != nil {
		defer webhookStore.Close()
	}

	backend, identityService, key, err := openAPIIdentity(store, env.installation, env.identityFile)
	if err != nil {
		return err
	}
	defer key.Destroy()
	planKey, err := deriveAPIKey(key, "change-plan")
	if err != nil {
		return err
	}
	pagination, err := deriveAPIKey(key, "release-cursor")
	if err != nil {
		return err
	}
	stageMAC, err := deriveAPIKey(key, "secret-stage-mac")
	if err != nil {
		return err
	}
	key.Destroy()
	stageSecret := supplySealer(store, stageMAC, agreement)
	clear(stageMAC[:])
	planSecret := secretvalue.New(planKey[:])
	clear(planKey[:])
	defer planSecret.Destroy()
	operator, err := bootstrapActor(env.installation)
	if err != nil {
		return err
	}
	state, err := backend.Access(ctx)
	if err != nil {
		return err
	}
	config := APIConfig{ManagementAddress: env.address, ManagementOrigin: state.Origin,
		BootstrapSocket: env.socket, AccessProfile: state.Profile, IsolationProfile: state.Isolation,
		TLSTermination: env.termination, WebhookAddress: env.webhookAddress}
	config.ProviderMaterial, err = configuredProviderMaterial(store, env.installation, agreement)
	if err != nil {
		return err
	}
	if err := env.configureManagementTLS(&config); err != nil {
		return err
	}
	deps := IdentityAPIDependencies(identityService, backend, operator)
	releaseDeps := ReleaseDependencies{
		Store: store, Identity: backend, Installation: env.installation, CursorKey: pagination, PlanKey: planSecret,
		StepUp: identityService, Confirmation: identityService.ConsumeConfirmationInTx,
		SecretStage:     stageSecret,
		GitHubIntake:    cpipc.Endpoint{Path: env.webhookSocket, PeerUID: env.webhookUID},
		GitHubPrincipal: model.SubjectID(env.installation), SupplyIntake: env.supplyIntake,
		WebhookStore: webhookStore, WebhookVerify: webhookVerify,
	}
	releaseDeps.InspectPrivateRegistry = privateRegistry
	if err := configureReleaseAPI(&deps, &releaseDeps); err != nil {
		return err
	}
	return serveReleaseWithRouteCompletion(ctx, config, deps, releaseDeps, agreement, backend, output)
}

// clusterRegistryFile named connector service account tokens for the API
// to verify clusters with. Verification runs under the connector identity, so
// the API refuses the setting instead of opening those credentials.
const clusterRegistryFile = "CODENAME_API_CLUSTER_REGISTRY_FILE"

var errClusterCredentials = errors.New(clusterRegistryFile +
	" is not supported: cluster verification runs in the connector; remove connector credentials from the control plane host")

// configureReleaseAPI configures providers and keeps Kubernetes credentials in the connector.
func configureReleaseAPI(deps *APIDependencies, releases *ReleaseDependencies) error {
	if os.Getenv(clusterRegistryFile) != "" {
		return errClusterCredentials
	}
	var err error
	releases.TailnetRedeemer, err = configuredTailnetClaims()
	if err != nil {
		return err
	}
	releases.ObserveRouteTXT, err = configuredRouteObserver()
	if err != nil {
		return err
	}
	issuer, err := configuredEnrollmentIssuer()
	if err != nil {
		return err
	}
	deps.Identity.ConfigureEnrollmentTokens(issuer)
	deps.BackupDestinationVerifier, err = configuredBackupProbe()
	if err != nil {
		return err
	}
	endpoint, err := routeRoleEndpoint(transitionSignerSocket, "CODENAME_TRANSITION_SIGNER_UID")
	if err != nil {
		return err
	}
	if endpoint != nil {
		review, confirm := cpipc.NewTransitionReviewer(*endpoint), cpipc.NewTransitionConfirmer(*endpoint)
		checkRoute := cpipc.NewRouteTransitionChecker(*endpoint)
		releases.Held = postgres.DeploymentHolds{CheckRetryAgent: cpipc.NewHeldRetryAgentChecker(*endpoint)}
		checkKubernetesRoute := cpipc.NewKubernetesRouteCapabilityChecker(*endpoint)
		releases.KubernetesRoute = func(ctx context.Context, request ports.KubernetesRouteCapabilityCheck) error {
			if err := checkKubernetesRoute(ctx, request); err != nil {
				return errcode.RUN001
			}
			return nil
		}
		releases.RouteTransition = func(ctx context.Context, request ports.RouteTransitionCheck) error {
			if err := checkRoute(ctx, request); err != nil {
				return errcode.RUN002
			}
			return nil
		}
		releases.TransitionConfirm, releases.TransitionAwait = awaitedTransitionConfirm(confirm), awaitedTransitionReview(review)
		releases.TransitionReview = func(ctx context.Context, request ports.TransitionAdoptionRequest) (ports.TransitionAdoptionEvidence, error) {
			evidence, err := review(ctx, request)
			if err != nil {
				return ports.TransitionAdoptionEvidence{}, errcode.RUN002
			}
			return evidence, nil
		}
	}
	return configureEdgeChecks(deps, releases)
}

func serveReleaseWithRouteCompletion(ctx context.Context, config APIConfig, deps APIDependencies, releaseDeps ReleaseDependencies, agreement *recipientAgreement, backend *postgres.IdentityStore, output io.Writer) error {
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	routeIPC, err := openAPIRouteCompletion(run, releaseDeps.Store, releaseDeps.Installation)
	if err != nil {
		return err
	}
	server, err := StartReleaseAPI(run, config, deps, releaseDeps)
	if err != nil {
		cancel()
		if routeIPC != nil {
			return errors.Join(err, routeIPC.Wait())
		}
		return err
	}
	lookup, err := configuredEnrollmentLookup(run, releaseDeps.Store, releaseDeps.Installation)
	if err != nil {
		cancel()
		return errors.Join(err, waitAPIWithRouteCompletion(cancel, server, routeIPC))
	}
	logger := log.New(output, slog.LevelInfo, redact.Redactor{})
	stopKeyMonitor := startRecipientMonitor(run, agreement, backend, logger)
	defer stopKeyMonitor()
	logger.Write(ctx, slog.LevelInfo, "bootstrap started", log.Fields{Component: "api", Phase: "started"})
	if err := serveAPI(run, cancel, func(context.Context) error {
		return waitAPIWithRouteCompletion(cancel, server, routeIPC)
	}, lookup); err != nil {
		return err
	}
	logger.Write(ctx, slog.LevelInfo, "bootstrap stopped", log.Fields{Component: "api", Phase: "stopped"})
	return nil
}

func (env apiEnvironment) configureManagementTLS(config *APIConfig) error {
	if env.certificate == "" && env.privateKey == "" {
		return nil
	}
	pair, err := tls.LoadX509KeyPair(env.certificate, env.privateKey)
	if err != nil {
		return err
	}
	config.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	return nil
}

func bootstrapActor(installation work.ID) (model.InstallAction, error) {
	subject, err := model.NewSubject(model.SubjectID(installation), model.SubjectHuman)
	if err != nil {
		return model.InstallAction{}, err
	}
	return model.NewInstallAction(installation, subject, model.InstallBootstrap)
}

func openAPIIdentity(store *postgres.Store, installation work.ID, keyFile string) (*postgres.IdentityStore, *identity.Service, secretvalue.Value, error) {
	keyData, err := readAPISecret(keyFile, 32)
	if err != nil {
		return nil, nil, secretvalue.Value{}, err
	}
	defer clear(keyData)
	return newAPIIdentity(store, installation, keyData)
}

func newAPIIdentity(store *postgres.Store, installation work.ID, keyData []byte) (*postgres.IdentityStore, *identity.Service, secretvalue.Value, error) {
	key := secretvalue.New(keyData)
	backend, err := postgres.NewIdentityStore(store, installation, key)
	if err != nil {
		key.Destroy()
		return nil, nil, secretvalue.Value{}, err
	}
	service, err := identity.New(identity.Store(backend), clock.Real{}, id.Random{}, installation, key)
	if err != nil {
		key.Destroy()
		return nil, nil, secretvalue.Value{}, err
	}
	return backend, service, key, nil
}

// IdentityAPIDependencies wires the installation and operation stores into the API.
func IdentityAPIDependencies(identityService *identity.Service, backend *postgres.IdentityStore, operator model.InstallAction) APIDependencies {
	deps := rest.IdentityDependencies(identityService, rest.IdentityBackend(backend), operator, func(ctx context.Context) (AccessState, error) {
		state, err := backend.Access(ctx)
		now := time.Now()
		notice := upgrade.ReadNotice(upgrade.NoticePath, now)
		return AccessState{Ready: state.Ready, AdminMFAConfigured: state.AdminMFA,
			LoginRateLimitEnabled: identityService.LoginRateLimitEnabled(), DREvidenceConfigured: state.DREvidenceConfigured, RestoreLocked: state.RestoreLocked,
			UpgradeLocked: state.UpgradeFailureLocked, UpgradeInProgress: state.UpgradeFailureLocked && upgrade.ReadProgress(upgrade.ProgressPath, now),
			HistoryRegressed: state.HistoryRegressed,
			AvailableVersion: notice.Version, MinSafeVersion: notice.MinSafeVersion}, err
	})
	deps.ReadOperation = func(ctx context.Context, principal ports.Principal, scope model.ScopeRef, application, operation work.ID) (rest.OperationView, error) {
		value, detail, err := backend.ReadOperation(ctx, principal, scope, application, operation)
		return rest.OperationView{Operation: value, Subject: detail.Subject, SubjectKind: detail.SubjectKind, Application: detail.Application,
			Release: detail.Release, FailureClass: detail.FailureClass, FailureCode: detail.FailureCode, CreatedAt: detail.CreatedAt, UpdatedAt: detail.UpdatedAt}, err
	}
	return deps
}

func waitAPIWithRouteCompletion(cancel context.CancelFunc, api *API, route *cpipc.Server) error {
	if route == nil {
		return api.Wait()
	}
	errs := make(chan error, 2)
	go func() { errs <- api.Wait() }()
	go func() { errs <- route.Wait() }()
	first := <-errs
	cancel()
	return errors.Join(first, <-errs)
}

func readAPISecret(path string, limit int64) ([]byte, error) {
	data, err := readPrivateAPISecret(path, limit)
	if err != nil {
		return nil, errAPIConfiguration
	}
	return data, nil
}

func readPrivateAPISecret(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errAPIConfiguration
	}
	root, err := openProtectedInputRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(path)
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !validPrivateAPISecret(before, limit) {
		return nil, errAPIConfiguration
	}
	file, err := openSecretKeyFile(root, name)
	if err != nil {
		if current, statErr := root.Lstat(name); statErr == nil && !os.SameFile(before, current) {
			return nil, errAPIConfiguration
		}
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !validPrivateAPISecret(info, limit) || !os.SameFile(before, info) {
		return nil, errAPIConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errAPIConfiguration
	}
	return data, nil
}

func validPrivateAPISecret(info os.FileInfo, limit int64) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 && info.Size() > 0 && info.Size() <= limit
}

func (config APIConfig) providerMaterial(ctx context.Context) (*cpipc.Server, error) {
	socket := config.ProviderMaterial
	if socket == nil {
		return nil, nil
	}
	return cpipc.StartMaterial(ctx, cpipc.Endpoint{Path: socket.Path, PeerUID: socket.WorkerUID}, socket.Intake)
}

func serveAPI(ctx context.Context, cancel context.CancelFunc, rest func(context.Context) error, intakes ...*cpipc.Server) error {
	defer cancel()
	done := make(chan error, len(intakes))
	count := 0
	for _, intake := range intakes {
		if intake == nil {
			continue
		}
		count++
		go func() {
			done <- intake.Wait()
			cancel()
		}()
	}
	err := rest(ctx)
	cancel()
	for range count {
		err = errors.Join(err, <-done)
	}
	return err
}

func deriveAPIKey(key secretvalue.Value, purpose string) (work.Digest, error) {
	var derived work.Digest
	err := key.Reveal(func(raw []byte) error {
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write([]byte("codename/api-key/v1/" + purpose))
		copy(derived[:], mac.Sum(nil))
		return nil
	})
	return derived, err
}

// awaitedTransitionConfirm confirms an adoption apply outside its tenant
// transaction and waits while the signer only lacks the stored observation.
func awaitedTransitionConfirm(confirm ports.TransitionAdoptionConfirmer) ports.TransitionAdoptionConfirmer {
	return func(ctx context.Context, request ports.TransitionAdoptionConfirmation) error {
		err := awaitTransitionObservation(ctx, transitionObservationWait, func(ctx context.Context) error {
			return confirm(ctx, request)
		})
		if errors.Is(err, ports.ErrTransitionObservationPending) {
			return errcode.RUN002
		}
		if err != nil {
			return errcode.PLAN003
		}
		return nil
	}
}

// awaitedTransitionReview waits before an adoption plan's transaction. The
// plan's own review decides after authorization, so a review that still
// waits answers E-RUN-002 from there.
func awaitedTransitionReview(review ports.TransitionAdoptionReviewer) func(context.Context, ports.TransitionAdoptionRequest) error {
	return func(ctx context.Context, request ports.TransitionAdoptionRequest) error {
		_ = awaitTransitionObservation(ctx, transitionObservationWait, func(ctx context.Context) error {
			_, err := review(ctx, request)
			return err
		})
		return nil
	}
}
