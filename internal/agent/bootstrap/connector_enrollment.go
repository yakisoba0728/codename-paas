package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const clusterConnector = "cluster-connector"

func (c sessionConfig) enrollmentRole() bool {
	return c.Role == "" || c.Role == "workload" || c.Role == clusterConnector
}

func prepareEnrollmentConfig(path, template string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return config.ErrPath
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := config.ReadPublic(template)
	if err != nil {
		return err
	}
	var c sessionConfig
	if json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil || !c.scoped() ||
		c.Role != clusterConnector || c.ReturnDirectory != filepath.Dir(path) ||
		c.AgentID != (work.ID{}) || c.EnrollmentGeneration != 0 {
		return config.ErrValues
	}
	if err := os.MkdirAll(c.ReturnDirectory, 0o700); err != nil {
		return err
	}
	if err := checkReturnDirectory(c.ReturnDirectory); err != nil {
		return err
	}
	err = installFile(path, raw, os.Link)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

func (r *runtimeRegistration) loadConnectorEnrollment() error {
	if r.Role != clusterConnector || r.Runtime != "kubernetes" || r.Session != nil || r.AgentID != (work.ID{}) ||
		os.Getenv(sessionConfigEnv) != "" || os.Getenv(edgeSessionConfigEnv) != "" {
		return errcode.AGENT001
	}
	raw, err := config.ReadPrivate(r.EnrollmentFile)
	if err != nil {
		return errcode.AGENT001
	}
	var c sessionConfig
	if json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil || !c.valid() ||
		c.Role != clusterConnector || c.InstallationID != r.InstallationID || c.TargetID != r.TargetID || r.JournalPath != "" {
		return errcode.AGENT001
	}
	keyID, err := connectorCertificateKey(c.Certificate)
	if err != nil {
		return err
	}
	r.AgentID, r.JournalPath = c.AgentID, c.Journal
	r.Session = &runtimeSessionConfig{
		Organization: c.OrganizationID, EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration,
		CertificateFile: c.Certificate, KeyFile: c.Identity, RootFile: c.CA, RootFingerprint: c.CAFingerprint,
		CPKeyID: c.SigningKeyID, CPPublicKey: c.SigningPublicKey, KeyID: keyID, Version: "0.1.0",
		EnrollmentAddress: c.EnrollmentAddress, ReturnDirectory: c.ReturnDirectory,
	}
	return nil
}

func connectorCertificateKey(path string) (string, error) {
	raw, err := config.ReadPublic(path)
	if err != nil {
		return "", errcode.AGENT001
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errcode.AGENT001
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", errcode.AGENT001
	}
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", errcode.AGENT001
	}
	fingerprint := sha256.Sum256(key)
	return hex.EncodeToString(fingerprint[:]), nil
}
