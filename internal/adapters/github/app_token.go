package github

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/platform/config"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

// LoadAppToken loads a worker-only GitHub App key and returns a short-lived installation-token credential issuer.
func LoadAppToken(appID, keyFile string) (func() (secretvalue.Value, error), error) {
	id, err := strconv.ParseUint(appID, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != appID {
		return nil, ErrInput
	}
	raw, err := config.ReadPrivate(keyFile)
	if err != nil {
		return nil, ErrInput
	}
	defer clear(raw)
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, ErrInput
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 {
		return nil, ErrInput
	}
	return func() (secretvalue.Value, error) {
		now := time.Now()
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
		claims := []byte(fmt.Sprintf(`{"iat":%d,"exp":%d,"iss":"%s"}`, now.Add(-time.Minute).Unix(), now.Add(8*time.Minute).Unix(), appID))
		body := header + "." + base64.RawURLEncoding.EncodeToString(claims)
		sum := sha256.Sum256([]byte(body))
		signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
		if err != nil {
			return secretvalue.Value{}, err
		}
		return secretvalue.New([]byte(body + "." + base64.RawURLEncoding.EncodeToString(signature))), nil
	}, nil
}
