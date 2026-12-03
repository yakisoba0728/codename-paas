package bootstrap

import (
	"encoding/json"
	"os"
	"strconv"
	"syscall"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
)

func configuredProviderMaterial(store *postgres.Store, installation ports.ID, apiKeys *secrets.StorageKeyring) (*ProviderMaterialSocket, error) {
	path := os.Getenv("CODENAME_PROVIDER_MATERIAL_SOCKET")
	peer := os.Getenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID")
	if path == "" && peer == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if path == "" || err != nil || uid == 0 {
		return nil, errAPIConfiguration
	}
	keyring := apiKeys.ForProviderIssuance()
	if keyring == nil {
		return nil, errAPIConfiguration
	}
	intake := postgres.ProviderIntake{Store: store, Installation: installation, ActiveKey: keyring.CheckIssuedKey}
	return &ProviderMaterialSocket{Path: path, WorkerUID: uint32(uid), Intake: intake}, nil
}

// LoadAPIRecipients loads the protected public recipient file shared by API sealing and provider intake.
func LoadAPIRecipients() (*secrets.StorageKeyring, error) {
	path := os.Getenv("CODENAME_SECRET_RECIPIENTS_FILE")
	if path == "" {
		return nil, nil
	}
	data, err := readAPIFile(path, 32<<10, func(info os.FileInfo) bool {
		owner, ok := info.Sys().(*syscall.Stat_t)
		return ok && int64(owner.Uid) == int64(os.Geteuid()) && info.Mode().Perm() == 0o400
	})
	if err != nil {
		return nil, err
	}
	var recipients map[ports.SecretPurpose]string
	if json.Unmarshal(data, &recipients) != nil || len(recipients) == 0 {
		return nil, errAPIConfiguration
	}
	keys, err := secrets.NewPublicKeyring(recipients)
	if err != nil {
		return nil, errAPIConfiguration
	}
	return keys, nil
}
