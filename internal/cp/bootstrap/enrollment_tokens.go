package bootstrap

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"os"

	"github.com/codename-dev/codename/internal/cp/rest"
	"github.com/codename-dev/codename/internal/cp/signer"
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

func configuredEnrollmentIssuer() (rest.EnrollmentTokenIssuer, error) {
	endpoint, keyFile, caFile := os.Getenv("CODENAME_ENROLLMENT_URL"),
		os.Getenv("CODENAME_ENROLLMENT_TOKEN_KEY_FILE"), os.Getenv("CODENAME_ENROLLMENT_CA_FILE")
	var issue rest.EnrollmentTokenIssuer
	if endpoint == "" && keyFile == "" && caFile == "" {
		return issue, nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.Path != "" || parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return issue, errAPIConfiguration
	}
	if _, err := validate.Port(parsed.Port()); err != nil {
		return issue, errAPIConfiguration
	}
	key, err := readAPISecret(keyFile, 32)
	defer clear(key)
	if err != nil || len(key) != 32 {
		return issue, errAPIConfiguration
	}
	tokens, err := signer.NewEnrollmentTokens(clock.Real{}, [32]byte(key))
	if err != nil {
		return issue, errAPIConfiguration
	}
	data, err := readAPISecret(caFile, 16<<10)
	if err != nil {
		return issue, errAPIConfiguration
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return issue, errAPIConfiguration
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA {
		return issue, errAPIConfiguration
	}
	fingerprint := work.Digest(sha256.Sum256(ca.Raw))
	return rest.EnrollmentTokenIssuer{Mint: tokens.MintCredential, URL: endpoint, CAFingerprint: "sha256:" + fingerprint.String()}, nil
}
