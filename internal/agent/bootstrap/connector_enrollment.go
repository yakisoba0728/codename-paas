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
	"github.com/codename-dev/codename/internal/workcodec"
)

const clusterConnector = "cluster-connector"

func (c sessionConfig) enrollmentRole() bool {
	return c.workloadRole() || enrolledRuntimes[c.Role] != ""
}

func (c sessionConfig) workloadRole() bool {
	return c.Role == "" || c.Role == "workload"
}

// prepareEnrollmentConfig copies the public template of a node that runs its session from the enrollment
// file into its private state, where the enrollment command completes it; a service whose user exists only
// while it runs cannot be given a private file of its own beforehand.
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
		enrolledRuntimes[c.Role] == "" || c.ReturnDirectory != filepath.Dir(path) ||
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

var enrolledRuntimes = map[string]string{clusterConnector: "kubernetes", "builder": "docker", "edge": "docker"}

func (r *runtimeRegistration) loadEnrollment() error {
	if runtime, ok := enrolledRuntimes[r.Role]; !ok || r.Runtime != runtime || r.Session != nil || r.AgentID != (work.ID{}) ||
		r.provisionsSealingKey() || os.Getenv(sessionConfigEnv) != "" || os.Getenv(edgeSessionConfigEnv) != "" {
		return errcode.AGENT001
	}
	raw, err := config.ReadPrivate(r.EnrollmentFile)
	if err != nil {
		return errcode.AGENT001
	}
	var c sessionConfig
	if json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil || !c.valid() || c.ReturnDirectory == "" ||
		c.Role != r.Role || c.InstallationID != r.InstallationID || c.TargetID != r.TargetID || r.JournalPath != "" {
		return errcode.AGENT001
	}
	keyID, err := enrollmentCertificateKey(c.Certificate)
	if err != nil {
		return err
	}
	version := workcodec.DockerCompatibility().Version
	if r.Role == "edge" {
		version = workcodec.EdgeRouteRequirement().Version
	}
	r.AgentID, r.JournalPath = c.AgentID, c.Journal
	r.Session = &runtimeSessionConfig{
		Organization: c.OrganizationID, EnrollmentGeneration: c.EnrollmentGeneration, TrustGeneration: c.TrustGeneration,
		CertificateFile: c.Certificate, KeyFile: c.Identity, RootFile: c.CA, RootFingerprint: c.CAFingerprint,
		CPKeyID: c.SigningKeyID, CPPublicKey: c.SigningPublicKey, KeyID: keyID, Version: version,
		EnrollmentAddress: c.EnrollmentAddress, ReturnDirectory: c.ReturnDirectory,
	}
	return nil
}

// provisionsSealingKey reports a sealing key file that an installer named in the registration.
func (r *runtimeRegistration) provisionsSealingKey() bool {
	return r.Builder != nil && (r.Builder.SealingKeyFile != "" || r.Builder.SealingPublicKey != "") ||
		r.Edge != nil && r.Edge.Connector != nil && (r.Edge.Connector.SealingKeyFile != "" || r.Edge.Connector.SealingPublicKey != "")
}

func enrollmentCertificateKey(path string) (string, error) {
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
