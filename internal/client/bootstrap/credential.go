package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/zalando/go-keyring"
)

const credentialService = "codename"
const tokenEnv = "CODENAME_TOKEN"

var errCredential = errors.New("management credential unavailable")

type credentialStore struct {
	get    func(service, account string) (string, error)
	set    func(service, account, token string) error
	delete func(service, account string) error
}

func osCredentials() credentialStore {
	return credentialStore{get: keyring.Get, set: keyring.Set, delete: keyring.Delete}
}

func (entry contextEntry) account() string {
	key := sha256.Sum256([]byte(entry.Server + "\x00" + strings.ToLower(entry.Organization) + "\x00" + entry.CredentialRef))
	return hex.EncodeToString(key[:])
}

func (credentials credentialStore) load(ctx context.Context, entry contextEntry) (secretvalue.Value, error) {
	if ctx.Err() != nil || entry.CredentialRef == "" {
		return secretvalue.Value{}, errCredential
	}
	value, err := credentials.get(credentialService, entry.account())
	if err != nil || value == "" || ctx.Err() != nil {
		return secretvalue.Value{}, errCredential
	}
	data := []byte(value)
	defer clear(data)
	return secretvalue.New(data), nil
}

func (credentials credentialStore) save(ctx context.Context, entry contextEntry, getenv func(string) string) error {
	token := getenv(tokenEnv)
	if ctx.Err() != nil || entry.CredentialRef == "" || token == "" || !credentialBound(entry, getenv) {
		return errCredential
	}
	if credentials.set(credentialService, entry.account(), token) != nil {
		return errCredential
	}
	return nil
}

func (credentials credentialStore) store(ctx context.Context, entry contextEntry, token secretvalue.Value) error {
	if ctx.Err() != nil {
		return errCredential
	}
	return credentials.put(entry, token)
}

func credentialBound(entry contextEntry, getenv func(string) string) bool {
	server, err := rest.Origin(getenv("CODENAME_SERVER"))
	return err == nil && server == entry.Server && strings.EqualFold(getenv("CODENAME_ORG"), entry.Organization)
}

func (credentials credentialStore) forgetSession(entry contextEntry) error {
	if entry.CredentialRef == "" || credentials.get == nil || credentials.delete == nil {
		return nil
	}
	account := entry.account()
	value, err := credentials.get(credentialService, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	if err != nil {
		return errCredential
	}
	if strings.HasPrefix(value, "cdn_session_") && credentials.delete(credentialService, account) != nil {
		return errCredential
	}
	return nil
}

func (credentials credentialStore) put(entry contextEntry, value secretvalue.Value) error {
	if credentials.set == nil {
		return errCredential
	}
	return value.Reveal(func(raw []byte) error {
		return credentials.set(credentialService, entry.account(), string(raw))
	})
}
