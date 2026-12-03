package bootstrap

import (
	"crypto/ed25519"
	"encoding/json"

	"github.com/codename-dev/codename/internal/adapters/registry/attestation"
	"github.com/codename-dev/codename/internal/platform/work"
)

type ociKeyBinding struct {
	Organization work.ID
	Registry     work.ID
	Generation   work.Generation
}

type ociTrustedKey struct {
	ociKeyBinding
	PublicKey []byte
}

func configuredSupplyIntake(enabled, keyFile string) (*SupplyIntakeConfig, error) {
	switch enabled {
	case "":
		if keyFile != "" {
			return nil, errAPIConfiguration
		}
		return nil, nil
	case "1":
	default:
		return nil, errAPIConfiguration
	}
	result := &SupplyIntakeConfig{}
	if keyFile != "" {
		keys, err := readOCITrustKeys(keyFile)
		if err != nil {
			return nil, err
		}
		result.OCIVerifier = keys
	}
	return result, nil
}

func readOCITrustKeys(keyFile string) (attestation.OCIKeys, error) {
	raw, err := readAPISecret(keyFile, 64<<10)
	if err != nil {
		return nil, err
	}
	var entries []ociTrustedKey
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 || len(entries) > 100 {
		return nil, errAPIConfiguration
	}
	keys := make(map[ociKeyBinding]ed25519.PublicKey, len(entries))
	for _, entry := range entries {
		binding := entry.ociKeyBinding
		if binding.Organization == (work.ID{}) || binding.Registry == (work.ID{}) || binding.Generation == 0 ||
			len(entry.PublicKey) != ed25519.PublicKeySize || keys[binding] != nil {
			return nil, errAPIConfiguration
		}
		keys[binding] = ed25519.PublicKey(entry.PublicKey)
	}
	return func(org, registryID work.ID, generation work.Generation) (ed25519.PublicKey, bool) {
		key, ok := keys[ociKeyBinding{Organization: org, Registry: registryID, Generation: generation}]
		return key, ok
	}, nil
}
