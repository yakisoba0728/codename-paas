package bootstrap

import (
	"encoding/json"
	"maps"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func configuredProviderMaterial(store *postgres.Store, installation ports.ID) (*ProviderMaterialSocket, error) {
	path := os.Getenv("CODENAME_PROVIDER_MATERIAL_SOCKET")
	peer := os.Getenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID")
	recipients := os.Getenv(providerKeysEnv)
	canonical := os.Getenv(recipientKeysEnv)
	if canonical != "" {
		active, err := readRecipients(canonical, os.Geteuid())
		if err != nil || checkProviderRecipients(canonical, os.Geteuid(), active) != nil {
			return nil, errSecretKeyFiles
		}
	}
	if path == "" && peer == "" && recipients == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if path == "" || err != nil || uid == 0 {
		return nil, errAPIConfiguration
	}
	if recipients == "" {
		recipients = canonical
	}
	if _, err := readRecipients(recipients, os.Geteuid()); err != nil {
		return nil, err
	}
	active := func(material ports.SealedProviderMaterial) bool {
		keys, err := readRecipients(recipients, os.Geteuid())
		if err != nil {
			return false
		}
		if canonical != "" && canonical != recipients {
			canonicalKeys, err := readRecipients(canonical, os.Geteuid())
			issuedKeys := map[ports.SecretPurpose]string{"connector": keys["connector"], "tailnet-join": keys["tailnet-join"]}
			activeKeys := map[ports.SecretPurpose]string{"connector": canonicalKeys["connector"], "tailnet-join": canonicalKeys["tailnet-join"]}
			if err != nil || !maps.Equal(issuedKeys, activeKeys) {
				return false
			}
		}
		keyring, err := secrets.NewPublicKeyring(keys)
		return err == nil && keyring.CheckIssuedKey(material)
	}
	intake := postgres.ProviderIntake{Store: store, Installation: installation, ActiveKey: active}
	return &ProviderMaterialSocket{Path: path, WorkerUID: uint32(uid), Intake: intake}, nil
}

func parseProviderRecipients(data []byte) (*secrets.StorageKeyring, error) {
	var recipients map[ports.SecretPurpose]string
	if json.Unmarshal(data, &recipients) != nil || len(recipients) == 0 {
		return nil, errAPIConfiguration
	}
	for purpose := range recipients {
		if purpose != "connector" && purpose != "tailnet-join" {
			return nil, errAPIConfiguration
		}
	}
	return secrets.NewPublicKeyring(recipients)
}
