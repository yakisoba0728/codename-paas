package bootstrap

import (
	"encoding/json"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func configuredProviderMaterial(store *postgres.Store, installation ports.ID) (*ProviderMaterialSocket, error) {
	path := os.Getenv("CODENAME_PROVIDER_MATERIAL_SOCKET")
	peer := os.Getenv("CODENAME_PROVIDER_MATERIAL_WORKER_UID")
	recipients := os.Getenv("CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE")
	if path == "" && peer == "" && recipients == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if path == "" || err != nil || uid == 0 {
		return nil, errAPIConfiguration
	}
	intake := postgres.ProviderIntake{Store: store, Installation: installation}
	if recipients != "" {
		data, err := readAPISecret(recipients, 8192)
		if err != nil {
			return nil, err
		}
		keyring, err := parseProviderRecipients(data)
		if err != nil {
			return nil, err
		}
		intake.ActiveKey = keyring.CheckIssuedKey
	}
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

func configuredTailnetClaims() (ports.TailnetJoinRedeemer, error) {
	path, uid := os.Getenv("CODENAME_TAILNET_CLAIM_SOCKET"), os.Getenv("CODENAME_TAILNET_CLAIM_WORKER_UID")
	if path == "" && uid == "" {
		return nil, nil
	}
	peer, err := strconv.ParseUint(uid, 10, 32)
	if path == "" || err != nil || peer == 0 {
		return nil, errAPIConfiguration
	}
	return cpipc.TailnetJoinClient(cpipc.Endpoint{Path: path, PeerUID: uint32(peer)})
}
