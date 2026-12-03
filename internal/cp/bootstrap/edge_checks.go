package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/adapters/cloudflare"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/adapters/tailscale"
	"github.com/codename-dev/codename/internal/cp/rest"
	verifyprovider "github.com/codename-dev/codename/internal/cp/rest/providers"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
	"github.com/codename-dev/codename/internal/transport/egress"
)

const edgeCheckSocket = "CODENAME_EDGE_CHECK_SOCKET"

func edgeCheckEndpoint(peerEnv string) (cpipc.Endpoint, error) {
	path, peer := os.Getenv(edgeCheckSocket), os.Getenv(peerEnv)
	if path == "" && peer == "" {
		return cpipc.Endpoint{}, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	endpoint := cpipc.Endpoint{Path: path, PeerUID: uint32(uid)}
	if err != nil || endpoint.Validate() != nil {
		return cpipc.Endpoint{}, errAPIConfiguration
	}
	return endpoint, nil
}

func configureEdgeChecks(deps *APIDependencies, releases *ReleaseDependencies) error {
	endpoint, err := edgeCheckEndpoint("CODENAME_EDGE_CHECK_WORKER_UID")
	if err != nil || endpoint.Path == "" {
		return err
	}
	check, err := cpipc.ProviderCheckClient(endpoint)
	if err != nil {
		return err
	}
	releases.TailnetRedeemer, err = cpipc.TailnetJoinClient(endpoint)
	releases.TailnetReady = cpipc.TailnetReady(endpoint)
	deps.VerifyProviderAccount = providerVerifier(check).Verify
	return err
}

func providerVerifier(check cpipc.ProviderCheck) verifyprovider.Verification {
	return verifyprovider.Verification{Clock: clock.Real{}, Resolve: func(_ context.Context, _ ports.Principal, org work.ID, account ports.ProviderAccountRef) (verifyprovider.CheckAccount, error) {
		return func(ctx context.Context) (ports.ScopeReport, error) {
			return check(ctx, org, account)
		}, nil
	}}
}

func configuredEdgeWorker(ctx context.Context, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	endpoint, err := edgeCheckEndpoint("CODENAME_EDGE_CHECK_API_UID")
	if err != nil || endpoint.Path == "" {
		return nil, err
	}
	keys, err := readEdgeCheckKeys()
	if err != nil {
		return nil, err
	}
	checks := EdgeWorkerChecks{Store: store, Installation: installation, Keys: keys, Egress: egress.New()}
	return cpipc.StartEdgeChecks(ctx, endpoint, checks.Redeem, checks.VerifyProvider, keys.CanOpen("tailnet-join"))
}

func readEdgeCheckKeys() (*secrets.StorageKeyring, error) {
	masterRaw, err := readAPISecret(os.Getenv("CODENAME_SECRET_MASTER_KEY_FILE"), 16<<10)
	if err != nil {
		return nil, err
	}
	defer clear(masterRaw)
	master := secretvalue.New(bytes.TrimSpace(masterRaw))
	defer master.Destroy()
	wrappedRaw, err := readAPISecret(os.Getenv("CODENAME_EDGE_CHECK_KEYS_FILE"), 128<<10)
	if err != nil {
		return nil, err
	}
	defer clear(wrappedRaw)
	var wrapped map[ports.SecretPurpose][]secrets.Ciphertext
	if json.Unmarshal(wrappedRaw, &wrapped) != nil || len(wrapped) == 0 {
		return nil, errAPIConfiguration
	}
	for purpose, versions := range wrapped {
		if len(versions) == 0 || (purpose != "provider-cloudflare" && purpose != "provider-tailscale" && purpose != "tailnet-join") {
			return nil, errAPIConfiguration
		}
	}
	public, err := secrets.NewPublicKeyring(nil)
	if err != nil {
		return nil, err
	}
	return public.Unlock(master, wrapped)
}

type EdgeWorkerChecks struct {
	Store        *postgres.Store
	Installation work.ID
	Keys         *secrets.StorageKeyring
	Egress       ports.Egress
}

func (w EdgeWorkerChecks) Redeem(ctx context.Context, grant ports.TailnetJoinAdmission) (secretvalue.Value, time.Time, error) {
	sealed, err := w.Store.TakeTailnetJoin(ctx, grant)
	if err != nil {
		return secretvalue.Value{}, time.Time{}, err
	}
	var result secretvalue.Value
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: grant.Organization}
	err = w.Keys.WithProviderVersion(scope, sealed.Version, sealed.Payload, func(key secretvalue.Value) error {
		return key.Reveal(func(raw []byte) error {
			if len(raw) == 0 || len(raw) > 1024 {
				return errcode.SECRET001
			}
			result = secretvalue.New(raw)
			return nil
		})
	})
	return result, sealed.Expires, err
}

func (w EdgeWorkerChecks) VerifyProvider(ctx context.Context, org work.ID, account ports.ProviderAccountRef) (ports.ScopeReport, error) {
	result := ports.ScopeReport{Account: account}
	material, err := w.Store.ReadProviderVerificationMaterial(ctx, w.Installation, org, work.ID(account))
	if err != nil {
		return result, err
	}
	scope := model.ScopeRef{InstallationID: w.Installation, OrganizationID: org}
	var checkErr error
	err = w.Keys.WithProviderVersion(scope, material.Version, material.Payload, func(value secretvalue.Value) error {
		checkErr = w.checkProviderScope(ctx, account, material, value)
		return nil
	})
	if err != nil {
		return result, errcode.PROVIDER001
	}
	result.Verified = checkErr == nil
	if errors.Is(checkErr, errcode.PROVIDER001) {
		return result, nil
	}
	return result, checkErr
}

func (w EdgeWorkerChecks) checkProviderScope(ctx context.Context, account ports.ProviderAccountRef, material postgres.ProviderVerificationMaterial, value secretvalue.Value) error {
	switch material.Provider {
	case "cloudflare":
		client, err := cloudflare.New(w.Egress, cloudflare.Scope{InstallationID: w.Installation, Account: account, AccountID: material.Account}, value)
		if err != nil {
			return err
		}
		_, err = client.VerifyAccountScope(ctx, material.Zones)
		return err
	case "tailscale":
		return w.checkTailnet(ctx, account, material, value)
	default:
		return errcode.PROVIDER001
	}
}

func (w EdgeWorkerChecks) checkTailnet(ctx context.Context, account ports.ProviderAccountRef, material postgres.ProviderVerificationMaterial, value secretvalue.Value) error {
	var credential struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	}
	if err := value.Reveal(func(raw []byte) error { return json.Unmarshal(raw, &credential) }); err != nil ||
		credential.ClientID == "" || credential.ClientSecret == "" {
		return errcode.PROVIDER001
	}
	secret := secretvalue.New([]byte(credential.ClientSecret))
	defer secret.Destroy()
	client, err := tailscale.New(w.Egress, tailscale.Scope{Account: account, Tailnet: material.Account, ClientID: credential.ClientID}, secret)
	if err != nil {
		return err
	}
	_, err = client.CheckAccess(ctx, account, ports.TagSet(material.Tags))
	return err
}

func tailnetClaim(releases ReleaseDependencies) rest.TailnetJoinClaim {
	return func(ctx context.Context, scope ports.TenantScope, session ports.HumanSession, server work.ID,
		operation model.OperationID, proof ports.StepUpToken) (secretvalue.Value, time.Time, error) {
		admission, err := releases.Identity.AdmitTailnetJoin(ctx, scope, session, server, operation, proof, releases.StepUp)
		if err != nil {
			return secretvalue.Value{}, time.Time{}, err
		}
		return releases.TailnetRedeemer(ctx, admission)
	}
}
