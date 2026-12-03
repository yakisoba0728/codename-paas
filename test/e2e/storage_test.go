//go:build linux && e2e && integration

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/jackc/pgx/v5/pgxpool"
)

const storageBucket = "ch20-backups"

type storageFiles struct {
	Master      string `json:"master"`
	Keys        string `json:"keys"`
	DSN         string `json:"dsn"`
	CA          string `json:"ca"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"privateKey"`
}

type storageReady struct {
	S3          string       `json:"s3"`
	Endpoint    string       `json:"endpoint"`
	Destination string       `json:"destination"`
	Files       storageFiles `json:"files"`
}

// backupStorage gives CH-20 a backup destination the shipped worker can verify end to end: a live MinIO bucket, a
// storage credential sealed under a fresh backup storage key the way an approved plan stages it, the worker's key
// files, and a TLS identity for the public address the harness relays storage traffic through. Egress refuses loopback and private targets, so the
// destination names the relay on the harness's disposable network, never MinIO itself.
func (p *controlPlane) backupStorage(command planeCommand) (any, error) {
	if err := p.owner(); err != nil {
		return nil, err
	}
	relay, err := netip.ParseAddrPort(command.Address)
	if err != nil || !ports.PublicEgressIP(relay.Addr()) || !filepath.IsAbs(command.Directory) {
		return nil, errors.New("storage needs a public relay address and an absolute output directory")
	}
	_, endpoint, accessKey, secretKey := testkit.S3(p.t, storageBucket)
	plain, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	org, err := work.ParseID(p.org)
	if err != nil {
		return nil, err
	}
	var secret, destination, plan, stage work.ID
	version := ports.SecretVersionRef{Purpose: "backup"}
	for _, target := range []*work.ID{&secret, &version.VersionID, &destination, &plan, &stage} {
		if *target, err = (id.Random{}).New(); err != nil {
			return nil, err
		}
	}
	version.SecretID = secret
	intent := ports.SecretStageIntent{
		Plan: model.ChangePlan{ID: model.PlanID(plan), Scope: model.ScopeRef{InstallationID: p.installation, OrganizationID: org},
			Action: "planBackupDestination", ExpiresAt: time.Now().Add(time.Hour)},
		Stage: ports.StagedValueRef(stage), Version: version,
	}
	sealed, keys, err := sealStorageCredential(intent, accessKey, secretKey)
	if err != nil {
		return nil, err
	}
	defer keys.master.Destroy()
	public := "https://" + relay.String()
	statements := []struct {
		sql  string
		args []any
	}{
		{"UPDATE codename.installations SET isolation_profile='evaluation' WHERE id=$1", []any{p.installation}},
		{"INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,'CH20_BACKUP_STORE','file')",
			[]any{org, secret}},
		{"INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,'backup')",
			[]any{org, secret, version.VersionID}},
		{"INSERT INTO codename.secret_payloads(org_id,version_id,key_id,ciphertext,purpose) VALUES ($1,$2,$3,$4,'backup')",
			[]any{org, version.VersionID, sealed.Payload.KeyID, sealed.Payload.Data}},
		{`INSERT INTO codename.backup_destinations(org_id,id,installation_id,name,endpoint,bucket,prefix,credential_version_id)
			VALUES ($1,$2,$3,'ch20-target',$4,$5,'cp',$6)`,
			[]any{org, destination, p.installation, public, storageBucket, version.VersionID}},
	}
	tx, err := p.admin.Begin(p.ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(p.ctx) }()
	for _, statement := range statements {
		if _, err := tx.Exec(p.ctx, statement.sql, statement.args...); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(p.ctx); err != nil {
		return nil, err
	}
	files, err := writeStorageFiles(command.Directory, keys, p.workerDSN, relay.Addr())
	if err != nil {
		return nil, err
	}
	if err := p.migrateWorkerQueue(); err != nil {
		return nil, err
	}
	return storageReady{S3: plain.Host, Endpoint: public, Destination: destination.String(), Files: files}, nil
}

// workerKeyFiles is what the worker role unlocks its keyring from: the installation master key and the manifest of
// storage keys wrapped to it, here one active key for the sealed version's purpose.
type workerKeyFiles struct {
	master   secretvalue.Value
	manifest []byte
}

// sealStorageCredential seals the storage credential exactly as an approved plan stages a backup secret version:
// bound to the organization scope and version under the active backup storage key, which only the worker unlocks
// with the installation master key in the returned files.
func sealStorageCredential(intent ports.SecretStageIntent, accessKey, secretKey string) (
	ports.SealedSecretStage, workerKeyFiles, error) {
	masterRecipient, master, err := secrets.GenerateMasterKey()
	if err != nil {
		return ports.SealedSecretStage{}, workerKeyFiles{}, err
	}
	sealed, manifest, err := sealUnderStorageKey(masterRecipient, intent, accessKey, secretKey)
	if err != nil {
		master.Destroy()
		return ports.SealedSecretStage{}, workerKeyFiles{}, err
	}
	return sealed, workerKeyFiles{master: master, manifest: manifest}, nil
}

func sealUnderStorageKey(masterRecipient string, intent ports.SecretStageIntent, accessKey, secretKey string) (
	ports.SealedSecretStage, []byte, error) {
	purpose := intent.Version.Purpose
	recipient, wrapped, err := secrets.GenerateStorageKey(masterRecipient, purpose)
	if err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	keyID, err := secrets.StorageKeyID(recipient)
	if err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	keys, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{purpose: recipient})
	if err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	manifest, err := json.Marshal(map[ports.SecretPurpose][]secrets.WrappedStorageKey{
		purpose: {{KeyID: keyID, Wrapped: wrapped, State: secrets.StorageKeyActive}},
	})
	if err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	mac := secretvalue.New(raw)
	clear(raw)
	defer mac.Destroy()
	credential, err := json.Marshal(map[string]string{"region": "us-east-1", "access_key_id": accessKey, "secret_key": secretKey})
	if err != nil {
		return ports.SealedSecretStage{}, nil, err
	}
	value := secretvalue.New(credential)
	clear(credential)
	defer value.Destroy()
	sealed, err := secrets.SealApprovedVersionStage(keys, mac, intent, value)
	return sealed, manifest, err
}

// writeStorageFiles writes the worker's master key and wrapped-key manifest (mode 0400, as the worker requires) and
// its DSN (mode 0600); the harness hands the three to the worker UID. It also writes a self-signed TLS identity for
// the relay address that the worker trusts through SSL_CERT_FILE.
func writeStorageFiles(dir string, keys workerKeyFiles, dsn string, relay netip.Addr) (storageFiles, error) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return storageFiles{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return storageFiles{}, err
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: relay.String()},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
		IPAddresses: []net.IP{relay.AsSlice()},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &signer.PublicKey, signer)
	if err != nil {
		return storageFiles{}, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return storageFiles{}, err
	}
	defer clear(private)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	files := storageFiles{
		Master: filepath.Join(dir, "secret-master-key"), Keys: filepath.Join(dir, "secret-keys.json"),
		DSN: filepath.Join(dir, "worker.dsn"), CA: filepath.Join(dir, "s3-ca.pem"),
		Certificate: filepath.Join(dir, "s3.crt"), PrivateKey: filepath.Join(dir, "s3.key"),
	}
	writes := []struct {
		path string
		data func() ([]byte, error)
		mode os.FileMode
	}{
		{files.Master, func() ([]byte, error) { return revealed(keys.master) }, 0o400},
		{files.Keys, func() ([]byte, error) { return bytes.Clone(keys.manifest), nil }, 0o400},
		{files.DSN, func() ([]byte, error) { return []byte(dsn), nil }, 0o600},
		{files.CA, func() ([]byte, error) { return bytes.Clone(certificate), nil }, 0o644},
		{files.Certificate, func() ([]byte, error) { return bytes.Clone(certificate), nil }, 0o600},
		{files.PrivateKey, func() ([]byte, error) {
			return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), nil
		}, 0o600},
	}
	for _, write := range writes {
		data, err := write.data()
		if err == nil {
			err = os.WriteFile(write.path, data, write.mode)
		}
		clear(data)
		if err != nil {
			return storageFiles{}, err
		}
	}
	return files, nil
}

func revealed(value secretvalue.Value) ([]byte, error) {
	var data []byte
	err := value.Reveal(func(raw []byte) error {
		data = append([]byte(nil), raw...)
		return nil
	})
	return data, err
}

func (p *controlPlane) migrateWorkerQueue() error {
	cfg, err := pgxpool.ParseConfig(p.migratorDSN)
	if err != nil {
		return err
	}
	cfg.ConnConfig.RuntimeParams["role"] = "codename_migrator"
	pool, err := pgxpool.NewWithConfig(p.ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := queue.Migrate(p.ctx, pool); err != nil {
		return err
	}
	acl, err := repositoryRoot(p.t).ReadFile("db/river-access.sql")
	if err != nil {
		return err
	}
	_, err = pool.Exec(p.ctx, strings.ReplaceAll(string(acl), ":'INSTALLATION_ID'", "'"+p.installation.String()+"'"))
	return err
}
